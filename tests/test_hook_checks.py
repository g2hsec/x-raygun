"""hook.observe / hook.probe 플러그인 테스트 (DESIGN §5, §9.2): tests/fakes 의 FakeHooksService 위에서 머리말 결과, 태그·패턴·판정 분류,
부재 판정 게이트, duration·evidence_only·suspend_on, 스크립트 적용 상태 줄, 요약 템플릿, 멱등성, ctx.state 직렬화, data 키,
hook.probe 의 네 결과와 auto_load, 그리고 §7.2 의 모든 hook.observe 항목 파라미터로 태그 분류를 확인한다. 기기·frida 불필요."""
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

from xraygun.checks import CheckContext, get_check
from xraygun.checks import hook as H
from xraygun.checks.base import REGISTRY, is_device_check
from xraygun.models import CheckItem, CheckSpec, Target
from tests.fakes import FakeClock, FakeHooksService, make_hook_event

EMOJI = re.compile("[\U0001F300-\U0001FAFF☀-➿⭐⭕‼⁉™ℹ↔-↪⌚-⏿▪-◾]")
OBSERVE = get_check("hook.observe").fn
PROBE = get_check("hook.probe").fn
DATA_KEYS = {"session_id", "restored_from", "scripts", "events", "event_refs", "unique", "dropped", "counts", "tags", "bypass_active", "signals", "files"}
CRYPTO01 = {"scripts": ["crypto_params_android", "crypto_params_ios"], "fail_tags": ["ecb", "ecb-default", "broken-alg"], "review_tags": ["cipher"],
            "absent_status": "pass",
            "summary_fail": "Cipher/CCCrypt 변환에 ECB 모드·모드 미지정 또는 DES/3DES/RC2/RC4/Blowfish 사용 {k}건(실행 중에 관측한 호출이므로 앱 패키지 밖의 코드도 포함, 백트레이스 기록) → 암호문 패턴 노출·복호화 가능",
            "summary_review": "대칭 암호 API 호출 {k}건({apis}; {tags}), 앱 코드의 ECB·취약 알고리즘 호출 미확인 → 증적의 변환 문자열·호출자와 보호 대상 데이터의 민감성 확인(AES/ECB/NoPadding 은 넣는 블록 수가 후킹에 보이지 않음)",
            "absent_summary": "대칭 암호 API 호출 미관측(세션 {s}초) → 수행한 기능 범위에서 암호 사용 미확인, 암복호화 기능 수행 후 재평가"}
PROBE_SCRIPT = {"name": "hook_detection_probe_android", "mode": "probe"}


def assert_wording(result) -> None:
    text = result.summary + "\n" + "\n".join(result.evidence)
    assert not EMOJI.search(text), text
    assert "!" not in result.summary and not re.search(r"(합니다|습니다|입니다|세요|십시오)", text), text
    assert not re.search("[←↔⇒]", text), text
    if result.status in ("pass", "fail", "review"):
        assert "→" in result.summary, result.summary


def make_ctx(svc, item: str = "CRYPTO-01", platform: str = "android", state: dict | None = None) -> CheckContext:
    group = item.split("-")[0]
    return CheckContext(target=Target(platform=platform, package="com.example.demoapp", device="demo"),
                        item=CheckItem(id=item, group=group, title=item), state=state if state is not None else {}, hooks=svc)


def observe(svc, params: dict, item: str = "CRYPTO-01", platform: str = "android", state: dict | None = None):
    result = OBSERVE(make_ctx(svc, item, platform, state), dict(params))
    assert_wording(result)
    return result


def probe(svc, params: dict, platform: str = "android", state: dict | None = None):
    result = PROBE(make_ctx(svc, "RESILIENCE-10", platform, state), dict(params))
    assert_wording(result)
    return result


def applied(*names: str) -> list[dict]:
    """훅 적용 결과(progress hooked)를 알린 스크립트 목록 원소: 결과를 알리지 않은 스크립트의 '미관측' 은 근거가 아니다 (RH-02)."""
    return [{"name": n, "progress": {"phase": "hooked", "hooked": 5, "failed": 0}} for n in names]


def crypto_service(**kw) -> FakeHooksService:
    kw.setdefault("scripts", applied("crypto_params_android", "crypto_params_ios"))
    return FakeHooksService(**kw)


# ---------------------------------------------------------------------------- 등록

def test_plugins_registered_for_both_platforms_as_device_checks():
    for name in ("hook.observe", "hook.probe"):
        info = REGISTRY[name]
        assert info.platforms == ("android", "ios")
        assert info.description and "→" not in info.description and not re.search(r"(합니다|세요)", info.description)
        assert is_device_check(name)
    assert H.hook_observe.__name__ == "hook_observe" and H.hook_probe.__name__ == "hook_probe"


def test_module_imports_nothing_optional():
    source = (ROOT / "xraygun" / "checks" / "hook.py").read_text(encoding="utf-8")
    body = source.split("if TYPE_CHECKING", 1)[0]
    imports = [line.strip() for line in body.splitlines() if re.match(r"^\s*(from|import)\s", line)]
    assert imports and not any("frida" in line or "hooks" in line or "flows" in line for line in imports), imports
    assert "import frida" not in source.split("if TYPE_CHECKING", 1)[1]


# ---------------------------------------------------------------------------- 머리말 (§5.1)

def test_preamble_hooks_disabled_skips():
    ctx = CheckContext(target=Target(platform="android"), item=CheckItem(id="CRYPTO-01", group="CRYPTO", title="t"), state={}, hooks=None)
    result = OBSERVE(ctx, CRYPTO01)
    assert result.status == "skip" and "hooks.enabled: false" in result.summary and "→" in result.summary
    svc, err = H._get_hooks(ctx)
    assert svc is None and err.status == "skip"


def test_preamble_service_error_is_errored():
    svc = crypto_service(state="error", diagnostic="frida-server 미응답 → adb forward 확인")
    result = observe(svc, CRYPTO01)
    assert result.status == "error" and result.summary == "후킹 서비스 오류: frida-server 미응답 → adb forward 확인"


@pytest.mark.parametrize("state,expected,ending", [
    ("idle", "후킹 세션 미부착(com.example.demoapp", "→ 부착 후 재평가 (xraygun hooks attach)"),
    ("connecting", "후킹 세션 미부착(연결 중: ", "→ 부착 후 재평가"), ("spawned", "후킹 세션 미부착(기동 후 부착 중: ", "→ 부착 후 재평가"),
    ("detached", "후킹 세션 미부착(분리됨: ", "→ 부착 후 재평가"),
])
def test_preamble_unattached_with_empty_buffer_skips_with_state_text(state, expected, ending):
    """idle(미부착) 은 '미부착(미부착: …)' 중복 없이 사유만 인용한다 (E2E-12)."""
    svc = crypto_service(state=state)
    result = observe(svc, CRYPTO01)
    assert result.status == "skip" and result.summary.startswith(expected) and result.summary.endswith(ending), result.summary
    assert "미부착(미부착" not in result.summary and "미부착(대기" not in result.summary
    assert svc.calls_named("ensure_loaded") == []


def test_preamble_waiting_names_the_package():
    svc = crypto_service(state="waiting", package="com.example.demoapp")
    result = observe(svc, CRYPTO01)
    assert result.status == "skip" and result.summary == "후킹 세션 미부착(앱 대기: com.example.demoapp 미실행) → 앱 실행 후 재평가"


def test_preamble_detached_with_buffer_continues_and_records_the_detach():
    svc = crypto_service(state="detached", signals={"last_detach": {"reason": "process-terminated", "ts": "2026-01-01T00:00:10+09:00"}})
    svc.add_event(tags=["cipher", "ecb-default"])
    result = observe(svc, CRYPTO01)
    assert result.status == "fail"
    assert any(line.startswith("세션 분리(프로세스 종료, 2026-01-01T00:00:10+09:00) → 분리 전 관측 버퍼로 평가") for line in result.evidence)


def test_preamble_restored_buffer_continues_with_restored_line():
    svc = crypto_service(state="idle", restored_from="hk-20251231-235900-4000", restored_events=12)
    svc.set_restored("hk-20251231-235900-4000", events=12, seconds=400)
    svc.add_event(tags=["cipher"], restored=True)
    result = observe(svc, CRYPTO01)
    assert result.status == "review"
    assert result.evidence[1] == "복원 세션 hk-20251231-235900-4000 포함 (12건)"
    assert result.data["restored_from"] == "hk-20251231-235900-4000"
    assert any("복원 " in line and "Cipher.getInstance" in line for line in result.evidence)


def test_preamble_startup_terminated_is_review():
    """SEM-08: 관측 행은 review 로 남되 요약이 RESILIENCE-10 행을 가리키며 자기 자신을 참조하지 않는다 (프로브 행은 별도 판정)."""
    svc = crypto_service(signals={"startup_terminated": True})
    result = observe(svc, CRYPTO01)
    assert result.status == "review"
    assert result.summary == "계측 탐지 대응(RESILIENCE-10)으로 부착 직후 세션 종료, 관측 불가 → 우회 스크립트 적용 후 재시도"
    assert result.summary == H.STARTUP_TERMINATED_SUMMARY


def test_startup_termination_does_not_hide_what_the_same_run_observed():
    """앱이 다시 부착된 직후 꺼져도 앞선 부착에서 관측한 취약은 남고, 사유는 증적 줄로 붙는다. 양호는 이 상태에서 확정하지 않는다."""
    svc = crypto_service(signals={"startup_terminated": True})
    svc.add_event(tags=["logging"], items=["OTHER-01"])
    none = observe(svc, CRYPTO01)
    assert (none.status, none.summary, none.data["waiting"]) == ("review", H.STARTUP_TERMINATED_SUMMARY, True)
    assert H.STARTUP_TERMINATED_NOTE not in none.evidence
    svc.add_event(tags=["cipher", "ecb-default"])
    seen = observe(svc, CRYPTO01)
    assert seen.status == "fail" and H.STARTUP_TERMINATED_NOTE in seen.evidence and "waiting" not in seen.data
    assert any("ecb-default" in line for line in seen.evidence)
    svc.set_load_state("crypto_params_android", "error")               # 적용 도중 앱이 꺼져 생긴 적용 실패도 관측을 가리지 않는다
    svc.set_load_state("crypto_params_ios", "error")
    assert observe(svc, CRYPTO01).status == "fail"
    svc = crypto_service(signals={"startup_terminated": True})
    svc.add_event(tags=["cipher", "gcm"])
    good = observe(svc, {**CRYPTO01, "review_tags": [], "pass_tags": ["gcm"]})
    assert (good.status, good.summary) == ("review", H.STARTUP_TERMINATED_SUMMARY)


# ---------------------------------------------------------------------------- 스크립트 해석·적용

def test_unknown_script_ref_is_errored_with_ref_name():
    svc = crypto_service()
    result = observe(svc, {"scripts": ["crypto_params_android", "no_such_script"]})
    assert result.status == "error" and result.summary == "스크립트 없음: no_such_script → xraygun hooks list 또는 hooks/ 디렉터리 확인"


def test_other_platform_only_scripts_skip():
    """양 플랫폼 항목에 한쪽 플랫폼 스크립트만 지정된 경우(내장 체크리스트의 STORAGE-03·PLATFORM-12/15/16·CODE-12 의 iOS 행): 설정 오류 안내가 아니라
    그 플랫폼은 수동 점검이라는 요약 (존재하지 않는 참조만 error)."""
    svc = crypto_service()
    result = observe(svc, {"scripts": ["crypto_params_ios"]})
    assert result.status == "skip"
    assert result.summary == "Android 대상 스크립트 없음 (스펙 scripts: crypto_params_ios) → Android 는 howto 의 수동 절차로 점검"
    result = observe(svc, {"scripts": ["crypto_params_android"]}, platform="ios")
    assert result.status == "skip"
    assert result.summary == "iOS 대상 스크립트 없음 (스펙 scripts: crypto_params_android) → iOS 는 howto 의 수동 절차로 점검"
    assert "scripts 확인" not in result.summary


def test_single_script_param_builtin_prefix_and_suffix_completion():
    svc = crypto_service()
    svc.add_event(tags=["cipher", "ecb"])
    for params in ({"script": "crypto_params"}, {"scripts": ["builtin:crypto_params_android"]}, {"script": "crypto_params_android"}):
        result = observe(svc, {**CRYPTO01, **{"scripts": None}, **params})
        assert result.status == "fail" and result.data["scripts"] == ["crypto_params_android"]
    result = observe(svc, {})
    assert result.status == "error" and "scripts 또는 script 없음" in result.summary


def test_ensure_loaded_receives_args_and_names():
    svc = crypto_service()
    observe(svc, {**CRYPTO01, "args": {"track_iv_reuse": True}})
    assert svc.calls_named("ensure_loaded") == [("ensure_loaded", ["crypto_params_android"], {"track_iv_reuse": True})]
    assert svc.calls_named("snapshot") == [("snapshot", ["crypto_params_android"])]


def test_disabled_script_lines_and_all_disabled_skip():
    svc = FakeHooksService(scripts=["crypto_params_android", "logging_android"], disabled=["logging_android"], attached_seconds=300)
    svc.add_event(tags=["cipher"])
    result = observe(svc, {"scripts": ["crypto_params_android", "logging_android"]})
    assert result.status == "review" and "[logging_android] hooks.disabled 로 비활성" in result.evidence
    only = observe(svc, {"scripts": ["logging_android"]})
    assert only.status == "skip" and only.summary == "스펙의 스크립트 전부 hooks.disabled → 후킹 점검 미수행"


def test_manual_only_probe_script_line_and_loading_line():
    svc = FakeHooksService(scripts=["crypto_params_android", PROBE_SCRIPT, {"name": "logging_android", "state": "loading"}],
                           load_states={"logging_android": "loading"}, attached_seconds=300)
    svc.add_event(tags=["cipher"])
    result = observe(svc, {"scripts": ["crypto_params_android", "hook_detection_probe_android", "logging_android"]})
    assert "[hook_detection_probe_android] 수동 적용 대상 (xraygun hooks load hook_detection_probe_android)" in result.evidence
    assert "[logging_android] 로드 중 → 적용 완료 후 재평가" in result.evidence


def test_script_error_lines_and_all_failed_is_errored():
    svc = FakeHooksService(scripts=["crypto_params_android", {"name": "logging_android", "progress": {"phase": "error", "detail": "Java 브리지 로드 실패"}}],
                           load_states={"logging_android": "error"}, attached_seconds=300)
    svc.add_event(tags=["cipher"])
    result = observe(svc, {"scripts": ["crypto_params_android", "logging_android"]})
    assert result.status == "review" and "[logging_android] 적용 실패: Java 브리지 로드 실패" in result.evidence
    svc.set_load_state("crypto_params_android", "error")
    result = observe(svc, {"scripts": ["crypto_params_android", "logging_android"]})
    assert result.status == "error" and result.summary.startswith("후킹 스크립트 적용 실패") and len(result.evidence) == 2


def test_failure_reason_of_the_service_is_shown_instead_of_the_lint_advice():
    """휴대폰 화면이 꺼져 앱이 멈춘 것인데 스크립트 구문을 확인하라고 안내하던 결함 (실기기 확인)."""
    svc = FakeHooksService(scripts=[{"name": "crypto_params_android", "state": "pending", "error": "앱이 응답하지 않음 → 화면 확인"},
                                    {"name": "logging_android", "state": "error", "error": "스크립트 생성 시간 초과 (30초): logging_android"}],
                           load_states={"crypto_params_android": "pending", "logging_android": "error"}, attached_seconds=300)
    result = observe(svc, {"scripts": ["crypto_params_android", "logging_android"]})
    assert result.status == "review" and "lint" not in result.summary
    assert "[crypto_params_android] 대기: 앱이 응답하지 않음 → 화면 확인" in result.evidence
    assert "[logging_android] 적용 실패: 스크립트 생성 시간 초과 (30초): logging_android" in result.evidence


def test_progress_unsupported_detail_surfaces_as_evidence_line():
    svc = FakeHooksService(scripts=[{"name": "crypto_params_android", "progress": {"phase": "unsupported", "detail": "javax.crypto.Cipher 클래스 미발견"}}])
    svc.add_event(tags=["cipher"])
    result = observe(svc, CRYPTO01)
    assert "[crypto_params_android] javax.crypto.Cipher 클래스 미발견" in result.evidence


# ---------------------------------------------------------------------------- 분류 (§5.2)

def test_fail_tags_win_and_default_summary_names_tags_and_apis():
    svc = crypto_service()
    svc.add_event(tags=["cipher", "ecb-default"], count=3)
    svc.add_event(tags=["cipher"], api="javax.crypto.Cipher.getInstance", args=["AES/GCM/NoPadding"])
    result = observe(svc, {"scripts": ["crypto_params_android"], "fail_tags": ["ecb-default"], "review_tags": ["cipher"]})
    assert result.status == "fail"
    assert result.summary == "후킹 관찰 4건 중 취약 패턴 3건 (cipher, ecb-default; Cipher.getInstance) → 취약 동작 관측"
    assert result.data["counts"] == {"fail": 3, "review": 1, "pass": 0, "other": 0}
    assert result.data["events"] == 4 and result.data["unique"] == 2
    assert result.data["tags"] == {"cipher": 4, "ecb-default": 3}


def test_fail_tags_unless_downgrades_to_review_when_unless_tag_seen_anywhere():
    svc = FakeHooksService(scripts=["biometric_ios"], platform="ios")
    svc.add_event(script="biometric_ios", api="-[LAContext evaluatePolicy:localizedReason:reply:]", args=["2"], ret="YES", tags=["event-bound"])
    params = {"scripts": ["biometric_ios"], "fail_tags": ["event-bound"], "fail_tags_unless": ["keychain-bound"], "review_tags": ["biometric"]}
    assert observe(svc, params, item="AUTH-04", platform="ios").status == "fail"
    svc.add_event(script="biometric_ios", api="SecAccessControlCreateWithFlags", args=["BiometryCurrentSet"], tags=["keychain-bound"], items=["AUTH-05"])
    downgraded = observe(svc, params, item="AUTH-04", platform="ios")
    assert downgraded.status == "review" and downgraded.data["counts"]["review"] == 1 and downgraded.data["counts"]["fail"] == 0


def test_review_pass_and_other_status_variants():
    svc = crypto_service()
    svc.add_event(tags=["cipher"])
    assert observe(svc, {"scripts": ["crypto_params_android"], "review_tags": ["cipher"]}).status == "review"
    good = observe(svc, {"scripts": ["crypto_params_android"], "pass_tags": ["cipher"]})
    assert good.status == "pass" and good.data["support_only"] is True                        # 양호 사례를 하나 보았을 뿐: 보조 근거
    assert observe(svc, {"scripts": ["crypto_params_android"]}).status == "review"            # other_status 기본 review
    seen = observe(svc, {"scripts": ["crypto_params_android"], "other_status": "pass"})
    assert seen.status == "pass" and "support_only" not in seen.data                          # 존재 확인 행은 확정 근거
    ignored = observe(svc, {"scripts": ["crypto_params_android"], "other_status": "ignore", "absent_status": "pass"})
    assert ignored.status == "pass" and ignored.summary.startswith("관련 API 호출 미관측(세션 300초)") and ignored.data["support_only"] is True
    assert ignored.data["counts"]["other"] == 1


def test_pass_summary_default_and_review_summary_without_tags():
    svc = crypto_service()
    svc.add_event(tags=["cipher"])
    passed = observe(svc, {"scripts": ["crypto_params_android"], "pass_tags": ["cipher"]})
    assert passed.summary == "후킹 관찰 1건, 취약 패턴 없음 → 관측 범위 내 이상 없음"
    svc2 = crypto_service()
    svc2.add_event(tags=[])
    reviewed = observe(svc2, {"scripts": ["crypto_params_android"]})
    assert reviewed.summary == "후킹 관찰 1건 (판정 보류 패턴 1건; 태그 없음) → 증적 수동 확인"


def test_patterns_over_args_ret_and_api_with_pattern_status():
    svc = crypto_service()
    svc.add_event(api="javax.crypto.Cipher.getInstance", args=["AES/CBC/PKCS5Padding"], ret="Cipher(AES/CBC/PKCS5Padding)", tags=["cipher"])
    params = {"scripts": ["crypto_params_android"], "patterns": [{"regex": r"CBC/PKCS5", "desc": "CBC 패딩"}], "review_tags": ["cipher"]}
    result = observe(svc, params)
    assert result.status == "fail" and any("패턴:CBC 패딩" in line for line in result.evidence)
    assert observe(svc, {**params, "pattern_status": "review"}).status == "review"
    api_hit = observe(svc, {"scripts": ["crypto_params_android"], "patterns": [{"regex": r"Cipher\.getInstance$", "desc": "api"}], "pattern_status": "review",
                            "other_status": "ignore"})
    assert api_hit.status == "review"
    bad = observe(svc, {"scripts": ["crypto_params_android"], "patterns": [{"regex": "(", "desc": "x"}]})
    assert bad.status == "error" and bad.summary.startswith("patterns 파라미터 오류")


def test_fail_tags_take_precedence_over_patterns_and_review_tags():
    svc = crypto_service()
    svc.add_event(tags=["cipher", "ecb"], args=["AES/ECB/PKCS5Padding"])
    params = {"scripts": ["crypto_params_android"], "fail_tags": ["ecb"], "patterns": [{"regex": "ECB", "desc": "ecb"}], "pattern_status": "review",
              "review_tags": ["cipher"]}
    assert observe(svc, params).status == "fail"


def test_verdict_is_combined_with_classified_evidence_worst_wins():
    """SEM-02: 사용자 스크립트 verdict 는 분류된 관측 증적과 최악값으로 합쳐진다. verdict 가 더 좋으면 증적(fail)이 판정을 정하고 verdict 는
    증적 줄로 남는다; verdict 가 (공동) 최악이면 그 요약이 앞선다."""
    svc = FakeHooksService(scripts=[{"name": "custom_demo", "mode": "custom", "origin": "project", "items": ["STORAGE-01"]}, "storage_writes_android"])
    svc.add_event(script="storage_writes_android", api="android.app.SharedPreferencesImpl$EditorImpl.putString", args=["auth_token", "<masked:28>"],
                  tags=["prefs-write", "plaintext-sensitive"])
    svc.add_event(script="custom_demo", kind="finding", status="fail", summary="사용자 스크립트 finding")
    params = {"scripts": ["storage_writes_android", "custom_demo"], "fail_tags": ["plaintext-sensitive"]}
    assert observe(svc, params, item="STORAGE-01").status == "fail"
    svc.set_verdict("custom_demo", "STORAGE-01", "pass", "사용자 스크립트 판정: 저장 값 암호화 확인")
    result = observe(svc, params, item="STORAGE-01")
    assert result.status == "fail" and result.summary == "사용자 스크립트 finding → 스크립트 판정"      # fail 쪽의 finding 요약이 앞선다
    assert any(line.startswith("스크립트 판정(pass) 사용자 스크립트 판정: 저장 값 암호화 확인 (custom_demo) → 관측 증적(fail)이 우선") for line in result.evidence)
    tagged = FakeHooksService(scripts=[{"name": "custom_demo", "mode": "custom", "origin": "project", "items": ["STORAGE-01"]}, "storage_writes_android"])
    tagged.add_event(script="storage_writes_android", api="putString", args=["auth_token", "<masked:28>"], tags=["prefs-write", "plaintext-sensitive"])
    tagged.set_verdict("custom_demo", "STORAGE-01", "pass", "암호화 확인")
    by_tags = observe(tagged, params, item="STORAGE-01")
    assert by_tags.status == "fail" and "취약 패턴 1건" in by_tags.summary and "plaintext-sensitive" in by_tags.summary
    svc.set_verdict("custom_demo", "STORAGE-01", "review", "재확인 필요 → 수동 검토")
    mid = observe(svc, params, item="STORAGE-01")
    assert mid.status == "fail" and any("스크립트 판정(review) 재확인 필요" in line for line in mid.evidence)
    svc.set_verdict("custom_demo", "STORAGE-01", "fail", "사용자 스크립트 판정: 평문 저장 확인")
    worst = observe(svc, params, item="STORAGE-01")
    assert worst.status == "fail" and worst.summary == "사용자 스크립트 판정: 평문 저장 확인 → 스크립트 판정"
    assert not any("관측 증적(fail)이 우선" in line for line in worst.evidence)
    only = FakeHooksService(scripts=[{"name": "custom_demo", "mode": "custom", "origin": "project", "items": ["STORAGE-01"]}, "storage_writes_android"])
    only.add_event(script="storage_writes_android", api="putString", args=["k", "v"], tags=["prefs-write"])
    only.set_verdict("custom_demo", "STORAGE-01", "review", "재확인 필요 → 수동 검토")
    assert observe(only, {**params, "review_tags": ["prefs-write"]}, item="STORAGE-01").summary == "재확인 필요 → 수동 검토"
    only.set_verdict("custom_demo", "STORAGE-01", "pass", "암호화 확인")              # 증적 review 가 verdict pass 보다 나쁘다 → review
    better = observe(only, {**params, "review_tags": ["prefs-write"]}, item="STORAGE-01")
    assert better.status == "review" and "관측 증적(review)이 우선" in "\n".join(better.evidence)


def test_verdict_for_other_item_or_script_is_ignored_and_worst_of_several_verdicts_wins():
    svc = FakeHooksService(scripts=[{"name": "a_custom", "mode": "custom"}, {"name": "b_custom", "mode": "custom"}, "crypto_params_android"])
    svc.set_verdict("a_custom", "CRYPTO-02", "fail", "다른 항목")
    svc.set_verdict("crypto_params_android", "CRYPTO-01", "fail", "스크립트 미지정 판정")
    svc.add_event(tags=["cipher"])
    result = observe(svc, {"scripts": ["a_custom", "b_custom"], "review_tags": ["cipher"]})
    assert result.status == "review"
    svc.set_verdict("a_custom", "CRYPTO-01", "pass", "a 판정")
    svc.set_verdict("b_custom", "CRYPTO-01", "review", "b 판정")
    assert observe(svc, {"scripts": ["a_custom", "b_custom"]}).status == "review"


def test_finding_status_and_summary_are_used_without_template():
    svc = FakeHooksService(scripts=[{"name": "custom_demo", "mode": "custom"}])
    svc.add_event(script="custom_demo", kind="finding", status="review", summary="세션 토큰 평문 저장 추정", items=["STORAGE-01"])
    svc.add_event(script="custom_demo", kind="finding", status="pass", summary="다른 항목", items=["STORAGE-07"])
    result = observe(svc, {"scripts": ["custom_demo"]}, item="STORAGE-01")
    assert result.status == "review" and result.summary == "세션 토큰 평문 저장 추정 → 스크립트 판정"
    assert any("판정 메시지(review) 세션 토큰 평문 저장 추정" in line for line in result.evidence)
    templated = observe(svc, {"scripts": ["custom_demo"], "summary_review": "사용자 판정 {k}건 → 수동 확인"}, item="STORAGE-01")
    assert templated.summary == "사용자 판정 1건 → 수동 확인"


def test_events_hinting_other_items_are_not_candidates():
    svc = crypto_service()
    svc.add_event(tags=["weak-hash"], items=["CRYPTO-04"])
    svc.add_event(tags=["cipher", "ecb"], items=["CRYPTO-01"])
    svc.add_event(tags=["cipher"])
    result = observe(svc, {"scripts": ["crypto_params_android"], "fail_tags": ["ecb", "weak-hash"], "review_tags": ["cipher"]}, item="CRYPTO-04")
    assert result.status == "fail" and result.data["events"] == 2 and result.data["unique"] == 2
    assert not any("ecb" in line for line in result.evidence)


# ---------------------------------------------------------------------------- 부재 판정·duration·evidence_only·suspend_on

def test_absent_status_gated_by_min_session_seconds_and_events_total():
    svc = FakeHooksService(scripts=applied("crypto_params_android", "logging_android"), attached_seconds=130)
    svc.add_event(script="logging_android", api="android.util.Log.d", args=["Auth", "x"], tags=["log"])
    result = observe(svc, CRYPTO01)
    assert result.status == "pass" and result.summary == "대칭 암호 API 호출 미관측(세션 130초) → 수행한 기능 범위에서 암호 사용 미확인, 암복호화 기능 수행 후 재평가"
    assert result.data["support_only"] is True
    short = FakeHooksService(scripts=applied("crypto_params_android", "logging_android"), attached_seconds=119)
    short.add_event(script="logging_android", api="android.util.Log.d", args=["Auth", "x"], tags=["log"])
    waiting = observe(short, CRYPTO01)
    assert waiting.status == "review" and waiting.summary == "관찰 119초, 앱 이벤트 1건 → 세션 지속 후 재평가"
    silent = FakeHooksService(scripts=applied("crypto_params_android"), attached_seconds=600)
    assert observe(silent, CRYPTO01).summary == "관찰 600초, 앱 이벤트 0건 → 세션 지속 후 재평가"
    custom = observe(svc, {**CRYPTO01, "min_session_seconds": 200})
    assert custom.status == "review" and custom.summary.startswith("관찰 130초")
    default_summary = observe(svc, {"scripts": ["crypto_params_android"], "absent_status": "fail"})
    assert default_summary.status == "fail" and default_summary.summary == "관련 API 호출 미관측(세션 130초) → 기능 수행 후 재점검"


def test_restored_seconds_do_not_count_toward_the_session_basis():
    """RH-04: 복원된 이전 세션의 시간은 지금 스크립트가 끊김 없이 관측한 시간이 아니다 → 미관측의 근거로 더하지 않는다."""
    svc = FakeHooksService(scripts=applied("crypto_params_android", "logging_android"), attached_seconds=30)
    svc.set_restored("hk-old", events=1, seconds=100)
    svc.add_event(script="logging_android", api="android.util.Log.d", args=["Auth", "x"], tags=["log"], restored=True)
    result = observe(svc, CRYPTO01)
    assert result.status == "review" and result.summary == "관찰 30초, 앱 이벤트 1건 → 세션 지속 후 재평가" and result.data["signals"]["restored_seconds"] == 100
    assert result.evidence[0].split(" | ")[2] == "부착 130초"


def test_duration_window_excludes_old_events():
    now_ms = time.time() * 1000
    svc = crypto_service()
    svc.add_event(tags=["cipher", "ecb"], ts=now_ms - 600_000, last_ts=now_ms - 600_000)
    svc.add_event(tags=["cipher"], ts=now_ms - 1_000, last_ts=now_ms - 1_000)
    whole = observe(svc, {"scripts": ["crypto_params_android"], "fail_tags": ["ecb"], "review_tags": ["cipher"]})
    assert whole.status == "fail" and whole.data["events"] == 2
    recent = observe(svc, {"scripts": ["crypto_params_android"], "fail_tags": ["ecb"], "review_tags": ["cipher"], "duration": 120})
    assert recent.status == "review" and recent.data["events"] == 1


def test_evidence_only_is_always_review():
    svc = crypto_service(attached_seconds=300)
    svc.add_event(tags=["raw-key"])
    params = {"scripts": ["crypto_params_android"], "review_tags": ["raw-key"], "evidence_only": True,
              "summary_review": "SecretKeySpec 생성 {k}건 → 키 보관 위치 수동 확인"}
    result = observe(svc, params, item="STORAGE-04")
    assert result.status == "review" and result.summary == "SecretKeySpec 생성 1건 → 키 보관 위치 수동 확인"
    failing = observe(svc, {"scripts": ["crypto_params_android"], "fail_tags": ["raw-key"], "evidence_only": True}, item="STORAGE-04")
    assert failing.status == "review" and failing.data["counts"]["fail"] == 1
    empty = crypto_service(attached_seconds=300)
    empty.add_event(script="other_script", api="x", args=[], tags=[])
    absent = observe(empty, {"scripts": ["crypto_params_android"], "absent_status": "pass", "evidence_only": True}, item="STORAGE-04")
    assert absent.status == "review" and absent.summary.startswith("관련 API 호출 미관측")


def test_suspend_on_exact_name_and_glob():
    svc = FakeHooksService(scripts=["root_detection_android"], bypass_active=["bypass_root_detection_android"], attached_seconds=300)
    svc.add_event(script="root_detection_android", api="java.io.File.exists", args=["/system/xbin/su"], tags=["root-check", "root-check-file"])
    params = {"scripts": ["root_detection_android"], "other_status": "pass", "suspend_on": ["bypass_root_detection_android"]}
    result = observe(svc, params, item="RESILIENCE-01")
    assert result.status == "review" and result.summary == "우회 스크립트 bypass_root_detection_android 적용 중 → 판정 보류, 해제 후 재평가"
    assert result.evidence[1] == "bypass_active: bypass_root_detection_android" and result.data["bypass_active"] == ["bypass_root_detection_android"]
    glob = observe(svc, {**params, "suspend_on": ["bypass_root_*"]}, item="RESILIENCE-01")
    assert glob.status == "review" and "판정 보류" in glob.summary
    unrelated = observe(svc, {**params, "suspend_on": ["bypass_pinning_*"]}, item="RESILIENCE-01")
    assert unrelated.status == "pass"
    svc.set_bypass([])
    assert observe(svc, params, item="RESILIENCE-01").status == "pass"


def test_suspend_by_technique_header_items_and_evidence_only_rows_keep_running():
    technique = {"name": "my_bypass", "mode": "technique", "origin": "project", "items": ["RESILIENCE-01"], "platforms": ["android"]}
    svc = FakeHooksService(scripts=["root_detection_android", technique], bypass_active=["my_bypass"], attached_seconds=300)
    svc.add_event(script="root_detection_android", api="java.io.File.exists", args=["/system/xbin/su"], tags=["root-check"])
    params = {"scripts": ["root_detection_android"], "other_status": "pass", "suspend_on": ["bypass_root_detection_android"]}
    assert observe(svc, params, item="RESILIENCE-01").summary.startswith("우회 스크립트 my_bypass 적용 중")
    assert observe(svc, params, item="RESILIENCE-04").status == "pass"
    evidence_only = observe(svc, {**params, "evidence_only": True}, item="RESILIENCE-01")
    assert evidence_only.status == "review" and "우회 스크립트 my_bypass 적용 중 → 증적 전용 행, 판정 영향 없음" in evidence_only.evidence


# ---------------------------------------------------------------------------- 요약 템플릿·증적·상태·data

def test_summary_templates_fill_placeholders_and_get_a_judgement_clause():
    svc = crypto_service(attached_seconds=321)
    svc.add_event(tags=["cipher", "ecb"], api="javax.crypto.Cipher.getInstance", args=["DES"], count=2)
    params = {"scripts": ["crypto_params_android", "crypto_params_ios"], "fail_tags": ["ecb"],
              "summary_fail": "취약 {k}건/{n}건 {tags} {apis} {scripts} {s}초 {unknown}"}
    result = observe(svc, params)
    assert result.summary == "취약 2건/2건 cipher, ecb Cipher.getInstance crypto_params_android 321초 {unknown} → 취약 동작 관측"
    absent = observe(crypto_service(attached_seconds=200, events=[make_hook_event(script="logging_android", tags=["log"])]),
                     {"scripts": ["crypto_params_android"], "absent_status": "pass", "absent_summary": "미관측 {s}초"})
    assert absent.summary == "미관측 200초 → 기능 수행 후 재점검"


def test_evidence_lines_shape_deciding_first_then_newest_with_backtrace_count_and_keep():
    clock = FakeClock(now=1_700_000_000.0)
    svc = crypto_service(clock=clock, attached_seconds=300)
    svc.dropped = 7
    svc.add_event(tags=["cipher", "ecb"], ts=1_700_000_000_000, last_ts=1_700_000_000_000, count=4, backtrace=["f1", "f2", "f3", "f4"])
    svc.add_event(tags=["cipher"], api="javax.crypto.Cipher.getInstance", args=["AES/GCM/NoPadding"], ret=None, ts=1_700_000_060_000)
    svc.add_event(tags=["cipher"], api="javax.crypto.Cipher.getInstance", args=["AES/CBC/PKCS5Padding"], ts=1_700_000_030_000)
    result = observe(svc, {"scripts": ["crypto_params_android"], "fail_tags": ["ecb"], "review_tags": ["cipher"], "keep": 2})
    first, rest = result.evidence[0], result.evidence[1:]
    assert first.startswith("첫 점검 ") and first.endswith(
        " | 세션 hk-20260101-000000-4242 | 부착 300초 | 이벤트 6건 (세션 전체, 고유 3건, 스크립트 폐기 7건)")
    event_lines = [line for line in rest if line.startswith("[")]
    assert len(event_lines) == 2 and "[cipher, ecb]" in event_lines[0] and "AES/GCM/NoPadding" in event_lines[1]      # 취약 판정의 근거가 먼저, 그다음 최신순
    assert "→" not in event_lines[1] and "[cipher]" in event_lines[1]
    assert rest[0] == "고유 이벤트 3건 중 일부 표시 (판정에 쓰인 이벤트 먼저)"
    assert result.evidence[-1] == "증적 파일: hooks/hk-20260101-000000-4242/crypto_params_android.jsonl"
    full = observe(svc, {"scripts": ["crypto_params_android"], "fail_tags": ["ecb"], "review_tags": ["cipher"]})
    ecb_index = next(i for i, line in enumerate(full.evidence) if "ecb" in line)
    assert full.evidence[ecb_index].endswith("[cipher, ecb] ×4") and re.match(r"^\[\d{2}:\d{2}:\d{2}\] 신규 javax", full.evidence[ecb_index])
    assert full.evidence[ecb_index + 1:ecb_index + 4] == ["    f1", "    f2", "    f3"] and not full.evidence[ecb_index + 4].startswith("    f4")
    order = [line for line in full.evidence if line.startswith("[")]
    assert ["ecb" in order[0], "AES/GCM/NoPadding" in order[1], "AES/CBC/PKCS5Padding" in order[2]] == [True] * 3 and len(order) == 3
    assert not any(line.startswith("고유 이벤트") for line in full.evidence)


def test_idempotent_runs_and_new_marker_only_on_first_sight():
    svc = crypto_service()
    svc.add_event(tags=["cipher", "ecb-default"])
    state: dict = {}
    first = observe(svc, CRYPTO01, state=state)
    second = observe(svc, CRYPTO01, state=state)
    assert (first.status, first.summary, first.data) == (second.status, second.summary, second.data)
    assert any(" 신규 " in line for line in first.evidence) and not any(" 신규 " in line for line in second.evidence)
    svc.add_event(tags=["cipher"], api="javax.crypto.Cipher.getInstance", args=["AES/GCM/NoPadding"])
    third = observe(svc, CRYPTO01, state=state)
    assert sum(1 for line in third.evidence if " 신규 " in line) == 1


def test_ctx_state_is_json_serialisable_and_resets_seen_on_session_change():
    svc = crypto_service()
    svc.add_event(tags=["cipher"])
    state: dict = {}
    observe(svc, CRYPTO01, state=state)
    assert set(state) == {"since", "session_id", "last_seq", "seen"}
    json.dumps(state)
    assert state["session_id"] == "hk-20260101-000000-4242" and state["last_seq"] >= 1 and len(state["seen"]) == 1
    asyncio.run(svc.command("restart"))
    svc.add_event(tags=["cipher"])
    result = observe(svc, CRYPTO01, state=state)
    assert state["session_id"].startswith("hk-restart-") and any(" 신규 " in line for line in result.evidence)
    assert result.evidence[0].split(" | ")[0] == f"첫 점검 {state['since']}"


def test_event_refs_follow_the_event_lines():
    """근거의 이벤트 줄과 같은 순서로 `세션:번호` 를 싣는다: 줄마다 그 후킹 이벤트를 연다."""
    from xraygun import findings
    svc = crypto_service()
    old = svc.add_event(tags=["cipher", "ecb"], args=["AES/ECB/PKCS5Padding"], session="hk-20251231-235900-4000", backtrace=["f1", "f2"])
    svc.add_event(tags=["cipher"], args=["AES/CBC/PKCS5Padding"])
    new = svc.add_event(tags=["cipher"], args=["AES/GCM/NoPadding"])
    params = {"scripts": ["crypto_params_android"], "fail_tags": ["ecb"], "review_tags": ["cipher"], "keep": 2}
    result = observe(svc, params)
    assert result.data["event_refs"] == [old.ref, new.ref]
    lines = [line for line in result.evidence if re.match(r"\[\d\d:", line)]
    assert len(lines) == 2 and "AES/ECB" in lines[0] and "AES/GCM" in lines[1]
    item = CheckItem(id="CRYPTO-01", group="CRYPTO", title="t", checks=[CheckSpec("hook.observe", params)])
    rows = findings.rows(item, {"status": "fail", "results": {"hook.observe": result.to_dict()}})
    assert {row["ref"]["ref"]: row["value"].split(" →")[0] for row in rows} == {old.ref: "AES/ECB/PKCS5Padding", new.ref: "AES/GCM/NoPadding"}


def test_seen_is_capped():
    svc = crypto_service()
    for i in range(SEEN := 520):
        svc.add_event(tags=["cipher"], api=f"api.{i}", args=[str(i)])
    state: dict = {}
    observe(svc, {"scripts": ["crypto_params_android"], "keep": 5}, state=state)
    assert len(state["seen"]) == H.SEEN_LIMIT == 500 and SEEN == 520


def test_data_keys_files_and_signals():
    svc = crypto_service(bypass_active=["bypass_pinning_android"])
    svc.add_event(tags=["cipher"])
    svc.add_event(kind="file", api=None, args=[], tags=[], name="prefs.xml", mime="text/xml", path="hooks/hk-20260101-000000-4242/crypto_params_android/000003_prefs.xml.txt")
    result = observe(svc, {"scripts": ["crypto_params_android"]})
    assert set(result.data) == DATA_KEYS
    assert result.data["files"] == ["hooks/hk-20260101-000000-4242/crypto_params_android.jsonl",
                                    "hooks/hk-20260101-000000-4242/crypto_params_android/000003_prefs.xml.txt"]
    assert result.data["signals"] == {"startup_terminated": False, "probe_outcome": "pending", "last_detach": None, "restored_seconds": 0}
    assert result.data["bypass_active"] == ["bypass_pinning_android"] and result.data["session_id"] == "hk-20260101-000000-4242"
    json.dumps(result.to_dict())
    assert "\\" not in json.dumps(result.data["files"])


def test_internal_exception_becomes_errored_result():
    class Broken(FakeHooksService):
        def snapshot(self, scripts):
            raise RuntimeError("boom")

    result = observe(Broken(scripts=["crypto_params_android"]), CRYPTO01)
    assert result.status == "error" and result.summary.startswith("플러그인 내부 오류(hook_observe): RuntimeError: boom")


def test_plugin_runs_fast_over_a_full_buffer():
    svc = crypto_service()
    for i in range(5000):
        svc.add_event(tags=["cipher"] if i % 7 else ["cipher", "ecb"], api="javax.crypto.Cipher.getInstance", args=[f"AES/{i}"], backtrace=["a", "b"])
    started = time.perf_counter()
    result = observe(svc, {**CRYPTO01, "patterns": [{"regex": "AES/49", "desc": "x"}]})
    assert result.status == "fail" and time.perf_counter() - started < 1.0


# ---------------------------------------------------------------------------- hook.probe (§5.3)

def probe_service(**kw) -> FakeHooksService:
    kw.setdefault("scripts", ["crypto_params_android", PROBE_SCRIPT])
    kw.setdefault("attached_seconds", 300)
    return FakeHooksService(**kw)


def test_probe_not_loaded_without_auto_load_is_review_with_manual_line():
    svc = probe_service()
    result = probe(svc, {"grace_seconds": 20, "auto_load": False})
    assert result.status == "review" and result.summary == H.PROBE_NOT_LOADED
    assert result.evidence[-1] == "[hook_detection_probe_android] 수동 적용 대상 (xraygun hooks load hook_detection_probe_android)"
    assert result.evidence[1].startswith("대상 API 14종: AccountManager.getPassword")
    assert svc.calls_named("command") == [] and set(result.data) == DATA_KEYS | {"waiting"}
    args = svc.calls_named("ensure_loaded")[0][2]
    assert args["targets"] == H.PROBE_TARGETS["android"] and args["grace_seconds"] == 20


def test_probe_targets_param_forwarded_and_default_script_per_platform():
    svc = FakeHooksService(scripts=[{"name": "hook_detection_probe_ios", "mode": "probe"}], platform="ios")
    result = probe(svc, {"targets": ["CCCrypt", "SecItemCopyMatching"]}, platform="ios")
    assert result.status == "review" and svc.calls_named("ensure_loaded")[0][1] == ["hook_detection_probe_ios"]
    assert svc.calls_named("ensure_loaded")[0][2]["targets"] == ["CCCrypt", "SecItemCopyMatching"]
    assert result.evidence[1] == "대상 API 2종: CCCrypt, SecItemCopyMatching"
    missing = probe(FakeHooksService(scripts=["crypto_params_android"]), {})
    assert missing.status == "error" and missing.summary.startswith("스크립트 없음: hook_detection_probe_android")
    disabled = probe(probe_service(disabled=["hook_detection_probe_android"]), {})
    assert disabled.status == "skip" and disabled.summary == "프로브 스크립트 hooks.disabled → 후킹 탐지 프로브 미수행"


def test_probe_auto_load_waits_for_gate_and_delay_then_requests_once():
    svc = probe_service(probe_gate=False, attached_seconds=50)
    state: dict = {}
    gated = probe(svc, {"auto_load": True, "delay_seconds": 120}, state=state)
    assert gated.status == "review" and gated.summary == "프로브 자동 적용 대기(관측 스크립트 로드 미완료) → 조건 충족 후 자동 적용"
    svc.probe_gate_value = True
    delayed = probe(svc, {"auto_load": True, "delay_seconds": 120}, state=state)
    assert delayed.summary == "프로브 자동 적용 대기(관측 50초 < 지연 120초) → 조건 충족 후 자동 적용" and svc.calls_named("command") == []
    svc.attached_seconds = 130
    requested = probe(svc, {"auto_load": True, "delay_seconds": 120}, state=state)
    assert requested.summary == "프로브 자동 적용 요청 → 다음 주기에 콜백·세션 종료 여부 평가"
    assert [c[1] for c in svc.calls_named("command")] == ["probe"] and svc.probe_active and "probe_requested" in state
    json.dumps(state)
    again = probe(svc, {"auto_load": True, "delay_seconds": 120}, state=state)
    assert [c[1] for c in svc.calls_named("command")] == ["probe"]
    assert again.status == "review" and "콜백 대기" in again.summary


def test_probe_fail_on_callbacks_and_findings():
    svc = probe_service()
    asyncio.run(svc.command("probe"))
    svc.add_event(script="hook_detection_probe_android", api="javax.crypto.Cipher.doFinal", args=[], ret=None, tags=["probe-callback"], count=4,
                  extra={"arg_lens": [24], "ret_len": 40})
    svc.add_event(script="hook_detection_probe_android", kind="finding", status="fail", api="javax.crypto.Cipher.doFinal",
                  summary="민감 API javax.crypto.Cipher.doFinal 후킹 성공, 콜백 데이터 수신 → 런타임 무결성 검증 부재", test="MASTG-TEST-0341")
    svc.add_event(script="hook_detection_probe_android", kind="finding", status="fail", api="java.security.KeyStore.getKey", summary="x → y")
    result = probe(svc, {"grace_seconds": 20})
    assert result.status == "fail"
    assert result.summary == "민감 API Cipher.doFinal, KeyStore.getKey 후킹 성공, 콜백 데이터 수신 4건 → 런타임 무결성 검증 부재"
    assert result.evidence[2] == H.PROBE_TELEMETRY_NOTE and result.data["counts"]["fail"] == 4
    assert result.evidence[-1] == "증적 파일: hooks/hk-20260101-000000-4242/hook_detection_probe_android.jsonl"
    svc.set_signal(probe_outcome="callbacks")
    assert probe(svc, {}).status == "fail"


def test_probe_terminated_is_pass_with_elapsed_ms_and_crash_summary():
    svc = probe_service(state="detached")
    asyncio.run(svc.command("probe"))
    svc.state = "detached"
    svc.add_event(script="hook_detection_probe_android", kind="finding", status="fail", api="javax.crypto.Cipher.doFinal", summary="x → y")
    svc.set_signal(probe_outcome="terminated", probe_loaded_at="2026-01-01T00:00:00+09:00",
                   last_detach={"reason": "process-terminated", "crash_summary": "demo RASP: hook detected", "ts": "2026-01-01T00:00:03+09:00"})
    result = probe(svc, {"grace_seconds": 20})
    assert result.status == "pass"
    assert result.summary == "프로브 적용 직후 세션 종료(reason=process-terminated, 3000ms) → 방어 대응 관측 (우회 가능성은 별도 평가)"
    assert result.evidence[2] == "세션 종료 reason=process-terminated, 크래시 요약: demo RASP: hook detected"
    svc.set_signal(probe_loaded_at=None)
    assert "20초 이내" in probe(svc, {"grace_seconds": 20}).summary


def test_probe_silent_and_pending_outcomes():
    svc = probe_service()
    asyncio.run(svc.command("probe"))
    pending = probe(svc, {"grace_seconds": 25})
    assert pending.status == "review" and pending.summary == "프로브 적용 후 콜백 대기(유예 25초) → 세션 종료·민감 API 호출 여부 관찰 중"
    svc.set_signal(probe_outcome="silent")
    silent = probe(svc, {})
    assert silent.status == "review" and silent.summary == H.PROBE_SILENT


def test_probe_preamble_and_startup_terminated_apply():
    """SEM-08: 프로브 전에 앱이 부착 직후 세션을 끝낸 것은 RESILIENCE-10 의 가장 강한 긍정 결과 → pass (크래시 요약 인용)."""
    assert probe(probe_service(state="waiting"), {}).status == "skip"
    svc = probe_service(signals={"startup_terminated": True,
                                 "last_detach": {"reason": "process-terminated", "crash_summary": "RASP: instrumentation detected", "ts": None}})
    result = probe(svc, {})
    assert result.status == "pass" and result.summary == H.STARTUP_TERMINATED_PROBE and "RESILIENCE-10" not in result.summary
    assert "세션 종료 reason=process-terminated, 크래시 요약: RASP: instrumentation detected" in result.evidence
    ios = FakeHooksService(scripts=[{"name": "hook_detection_probe_ios", "mode": "probe"}], platform="ios", attached_seconds=3,
                           signals={"startup_terminated": True})
    assert probe(ios, {}, platform="ios").status == "pass"
    ctx = CheckContext(target=Target(platform="android"), item=CheckItem(id="RESILIENCE-10", group="RESILIENCE", title="t"), state={}, hooks=None)
    assert PROBE(ctx, {}).status == "skip"


def test_call_command_schedules_on_a_running_loop_without_blocking():
    svc = probe_service()

    async def scenario():
        H._call_command(svc, "probe")
        assert not svc.probe_active            # 예약만 되고 아직 실행되지 않음
        await asyncio.sleep(0)
        return svc.probe_active

    assert asyncio.run(scenario()) is True

    class SyncService(FakeHooksService):
        def command(self, action, **kw):      # 동기 command 도 허용
            self.calls.append(("command", action, kw))
            return {"state": "attached"}

    assert H._call_command(SyncService(), "probe") == {"state": "attached"}


def test_elapsed_ms_accepts_iso_and_epoch():
    assert H._elapsed_ms("2026-01-01T00:00:00+00:00", "2026-01-01T00:00:02.500000+00:00") == 2500
    assert H._elapsed_ms(1_700_000_000, 1_700_000_001) == 1000
    assert H._elapsed_ms(1_700_000_000_000, 1_700_000_000_250) == 250
    assert H._elapsed_ms(None, "2026-01-01T00:00:00") is None and H._elapsed_ms("bogus", "2026-01-01") is None


# ---------------------------------------------------------------------------- §7.2 항목 파라미터 (hook.observe 전 항목)

CHECKLIST_PATH = ROOT / "xraygun" / "checklists" / "mobile_masvs_ko.yaml"
# 설계 §7.2 의 hook.observe 항목 46개 + P13 결정 E1 의 AUTH-02 증적 전용 행 = 47개 (hook.probe 는 RESILIENCE-10 하나). 파라미터는 출하
# 체크리스트에서 읽는다: 동결 사본은 YAML 과 어긋나도 알아채지 못했다 (R2-26). 항목 집합만 여기에 고정해 체크리스트 쪽의 추가·삭제를 잡는다.
SECTION_7_2_OBSERVE_ITEMS = frozenset({
    "STORAGE-01", "STORAGE-02", "STORAGE-03", "STORAGE-04", "STORAGE-05", "STORAGE-07", "STORAGE-09", "CRYPTO-01", "CRYPTO-02", "CRYPTO-03",
    "CRYPTO-04", "CRYPTO-08", "CRYPTO-12", "CRYPTO-13", "AUTH-02", "AUTH-04", "AUTH-05", "AUTH-06", "NETWORK-01", "NETWORK-03", "NETWORK-04",
    "NETWORK-06",
    "PLATFORM-01", "PLATFORM-02", "PLATFORM-03", "PLATFORM-07", "PLATFORM-08", "PLATFORM-09", "PLATFORM-10", "PLATFORM-11", "PLATFORM-12",
    "PLATFORM-13", "PLATFORM-14", "PLATFORM-15", "PLATFORM-16", "CODE-04", "CODE-12", "RESILIENCE-01", "RESILIENCE-02", "RESILIENCE-04",
    "RESILIENCE-13", "RESILIENCE-16", "RESILIENCE-18", "PRIVACY-01", "PRIVACY-02", "PRIVACY-04", "PRIVACY-09",
})
SECTION_7_2_PROBE_ITEMS = frozenset({"RESILIENCE-10"})


def load_hook_specs(path: Path = CHECKLIST_PATH) -> tuple[dict[str, dict], dict[str, dict]]:
    """병합 체크리스트의 (hook.observe params, hook.probe params): 항목 id → params 사본. xraygun.hooks 는 import 하지 않는다."""
    import yaml
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    observe: dict[str, dict] = {}
    probe: dict[str, dict] = {}
    for item in data.get("items", []) or []:
        for spec in item.get("checks", []) or []:
            if spec.get("name") == "hook.observe":
                observe[str(item["id"])] = json.loads(json.dumps(spec.get("params") or {}))
            elif spec.get("name") == "hook.probe":
                probe[str(item["id"])] = json.loads(json.dumps(spec.get("params") or {}))
    return observe, probe


SPECS, PROBE_SPECS = load_hook_specs()
PLACEHOLDER_RX = re.compile(r"\{(n|k|u|d|s|tags|apis|scripts)\}")


def spec_platform(params: dict) -> str:
    return "android" if any(s.endswith("_android") for s in params["scripts"]) else "ios"


def spec_service(params: dict, platform: str, attached: int = 300) -> tuple[FakeHooksService, list[str]]:
    names = [s for s in params["scripts"] if s.endswith(f"_{platform}")]
    svc = FakeHooksService(scripts=applied(*names), platform=platform, attached_seconds=attached)
    return svc, names


@pytest.mark.parametrize("item", sorted(SPECS))
def test_section_7_2_item_params_classify_their_tags(item):
    params = SPECS[item]
    platform = spec_platform(params)
    evidence_only = params.get("evidence_only", False)
    expectations: list[tuple[list[str], str]] = []
    if params.get("fail_tags"):
        expectations.append(([params["fail_tags"][0]], "review" if evidence_only else "fail"))
    if params.get("review_tags"):
        expectations.append(([params["review_tags"][0]], "review"))
    if params.get("pass_tags"):
        expectations.append(([params["pass_tags"][0]], "review" if evidence_only else "pass"))
    if params.get("other_status") == "pass":
        expectations.append((["some-other-tag"], "pass"))
    assert expectations, item
    for tags, expected in expectations:
        svc, names = spec_service(params, platform)
        svc.add_event(script=names[0], api="demo.api.call", args=["x"], ret="y", tags=tags)
        result = observe(svc, params, item=item, platform=platform)
        assert result.status == expected, (item, tags, result.summary)
        assert not PLACEHOLDER_RX.search(result.summary), result.summary
        assert result.data["scripts"] == names
    # 부재: 세션 300초, 다른 스크립트의 앱 이벤트 1건 → absent_status (evidence_only 행은 항상 review)
    svc, names = spec_service(params, platform)
    svc.add_event(script="other_script", api="demo.other", args=[], tags=[])
    absent = observe(svc, params, item=item, platform=platform)
    expected_absent = "review" if evidence_only else params.get("absent_status", "review")
    assert absent.status == expected_absent, (item, absent.summary)
    assert absent.data.get("support_only", False) is (expected_absent == "pass"), (item, absent.data)          # 미관측은 항상 보조 근거
    assert not PLACEHOLDER_RX.search(absent.summary)
    if params.get("absent_summary"):
        assert absent.summary == H._render(params["absent_summary"], {"s": 300, "n": 0, "k": 0}, H.ABSENT_JUDGEMENT)


def test_section_7_2_fail_tags_unless_items_downgrade():
    for item in ("AUTH-04", "AUTH-06"):
        params = SPECS[item]
        svc, names = spec_service(params, "ios")
        svc.add_event(script=names[0], api="a", args=[], tags=[params["fail_tags"][0]])
        svc.add_event(script=names[0], api="b", args=[], tags=[params["fail_tags_unless"][0]])
        result = observe(svc, params, item=item, platform="ios")
        assert result.status in ("review", "pass") and result.data["counts"]["fail"] == 0, item


def test_section_7_2_suspend_on_items_are_suspended_by_their_bypass_scripts():
    for item in ("RESILIENCE-01", "RESILIENCE-02", "RESILIENCE-18", "AUTH-04"):
        params = SPECS[item]
        platform = spec_platform(params)
        svc, names = spec_service(params, platform)
        pattern = params["suspend_on"][0]
        active = pattern.replace("*", f"detection_{platform}")      # YAML 의 fnmatch 글롭(bypass_root_*)에 맞는 운영자 스크립트 이름
        svc.set_bypass([active])
        svc.add_event(script=names[0], api="a", args=[], tags=["x"])
        result = observe(svc, params, item=item, platform=platform)
        assert result.status == "review" and result.summary.startswith(f"우회 스크립트 {active} 적용 중"), (item, result.summary)


def test_section_7_2_covers_every_hook_observe_item_of_the_design():
    """hook.* 스펙 48개 = hook.observe 47(설계 §7.2 의 46 + P13 결정 E1 의 AUTH-02 증적 전용 행) + hook.probe 1 (RESILIENCE-10). 파라미터는 출하 YAML
    그대로이므로 체크리스트 변경이 조용히 비껴갈 수 없다 (R2-26); CRYPTO01 동결 사본은 YAML 과 같아야 한다."""
    assert set(SPECS) == SECTION_7_2_OBSERVE_ITEMS and len(SPECS) == 47 and set(PROBE_SPECS) == SECTION_7_2_PROBE_ITEMS
    assert all(not PLACEHOLDER_RX.search(v) or "→" in v for p in SPECS.values() for k, v in p.items() if k.startswith("summary") or k == "absent_summary")
    assert all(isinstance(p.get("scripts"), list) and p["scripts"] for p in SPECS.values())
    assert SPECS["CRYPTO-01"] == CRYPTO01 and SPECS["RESILIENCE-13"]["scripts"] == ["strictmode_android", "logging_android", "logging_ios"]
    assert PROBE_SPECS["RESILIENCE-10"].get("auto_load") is False
    # E1: AUTH-02 증적 전용(auth-header), NETWORK-06 의 trust_eval_*, CRYPTO-03 양 플랫폼, CRYPTO-12 의 iOS 는 keychain_access_ios 만
    assert SPECS["AUTH-02"]["scripts"] == ["network_apis_android", "network_apis_ios"] and SPECS["AUTH-02"]["evidence_only"] is True
    assert {"trust_eval_android", "trust_eval_ios"} <= set(SPECS["NETWORK-06"]["scripts"]) and SPECS["NETWORK-06"]["evidence_only"] is True
    assert SPECS["CRYPTO-03"]["scripts"] == ["crypto_params_android", "crypto_params_ios"]
    assert [s for s in SPECS["CRYPTO-12"]["scripts"] if s.endswith("_ios")] == ["keychain_access_ios"]


# ---------------------------------------------------------------------------- 데모 고정 파일 → 항목 판정 (xraygun.hooks 미사용)

FIXTURE_ROOT = ROOT / "xraygun" / "demo" / "hooks"
FIXTURE_EXPECTATIONS = [
    ("android", "crypto_params_android", "CRYPTO-01", "fail"), ("android", "crypto_params_android", "CRYPTO-02", "fail"),
    ("android", "crypto_params_android", "CRYPTO-04", "review"), ("android", "crypto_params_android", "CRYPTO-08", "review"),
    ("android", "storage_writes_android", "STORAGE-01", "fail"), ("android", "logging_android", "STORAGE-07", "fail"),
    ("ios", "logging_ios", "RESILIENCE-13", "review"), ("android", "network_apis_android", "NETWORK-01", "fail"),
    ("android", "network_apis_android", "NETWORK-03", "review"), ("android", "trust_eval_android", "NETWORK-04", "review"),
    ("android", "pinning_observe_android", "NETWORK-06", "review"), ("android", "root_detection_android", "RESILIENCE-01", "pass"),
    ("ios", "keychain_access_ios", "STORAGE-05", "fail"), ("ios", "keychain_access_ios", "STORAGE-01", "review"),
    ("ios", "logging_ios", "STORAGE-07", "fail"), ("ios", "pinning_observe_ios", "NETWORK-06", "review"),
    ("android", "network_apis_android", "AUTH-02", "review"), ("android", "trust_eval_android", "NETWORK-06", "review"),   # P13 결정 E1
    ("ios", "network_apis_ios", "AUTH-02", "review"), ("ios", "trust_eval_ios", "NETWORK-06", "review"),   # E1 iOS 라우팅 (리뷰 수정 F-2)
    ("ios", "keychain_access_ios", "CRYPTO-12", "review"),                                                 # 사용 조건 이벤트만 (리뷰 수정 F-3)
]


def fixture_service(platform: str, script: str, item: str | None = None) -> FakeHooksService:
    """고정 파일의 evidence/finding/verdict 메시지를 FakeHooksService 버퍼로 옮긴다 (xraygun.hooks 없이 JSON 만 읽는다).
    item 을 주면 그 §7.2 스펙의 다른 스크립트 이름도 카탈로그가 알도록 해 resolve_scripts 가 KeyError 를 내지 않게 한다."""
    siblings = set(SPECS[item]["scripts"]) if item else set()
    svc = FakeHooksService(scripts=[script if script != "custom_demo" else {"name": "custom_demo", "mode": "custom", "origin": "project",
                                                                            "items": ["STORAGE-01"], "platforms": [platform]}],
                           platform=platform, attached_seconds=300, builtin_names=siblings - {script})
    for line in (FIXTURE_ROOT / platform / f"{script}.jsonl").read_text(encoding="utf-8").splitlines():
        entry = json.loads(line)
        payload = (entry.get("message") or {}).get("payload") if isinstance(entry.get("message"), dict) else None
        if not payload or payload.get("kind") not in ("evidence", "finding", "verdict") or ("api" not in payload and payload["kind"] == "evidence"):
            continue
        fields = {k: payload[k] for k in ("api", "args", "ret", "tags", "test", "items", "backtrace", "extra", "status", "summary", "item") if k in payload}
        svc.add_event(script=script, kind=payload["kind"], **fields)
    return svc


@pytest.mark.parametrize("platform,script,item,expected", FIXTURE_EXPECTATIONS, ids=[f"{s}:{i}" for _p, s, i, _e in FIXTURE_EXPECTATIONS])
def test_demo_fixture_events_drive_the_section_7_2_verdicts(platform, script, item, expected):
    svc = fixture_service(platform, script, item)
    result = observe(svc, SPECS[item], item=item, platform=platform)
    assert result.status == expected, (item, result.summary)
    assert result.data["events"] >= 1 and not PLACEHOLDER_RX.search(result.summary)


def test_demo_probe_fixture_findings_make_hook_probe_fail_until_the_service_reports_termination():
    for platform in ("android", "ios"):
        script = f"hook_detection_probe_{platform}"
        svc = FakeHooksService(scripts=[{"name": script, "mode": "probe"}], platform=platform, attached_seconds=300)
        for line in (FIXTURE_ROOT / platform / f"{script}.jsonl").read_text(encoding="utf-8").splitlines():
            entry = json.loads(line)
            payload = (entry.get("message") or {}).get("payload") if isinstance(entry.get("message"), dict) else None
            if payload and payload.get("kind") in ("evidence", "finding") and ("api" in payload):
                fields = {k: payload[k] for k in ("api", "args", "ret", "tags", "test", "items", "extra", "status", "summary") if k in payload}
                svc.add_event(script=script, kind=payload["kind"], **fields)
        asyncio.run(svc.command("probe"))
        result = probe(svc, {"grace_seconds": 20}, platform=platform)
        assert result.status == "fail" and "후킹 성공" in result.summary and result.data["counts"]["fail"] == 2
        svc.set_signal(probe_outcome="terminated", last_detach={"reason": "process-terminated", "crash_summary": "demo RASP: hook detected", "ts": None})
        assert probe(svc, {"grace_seconds": 20}, platform=platform).status == "pass"


def test_demo_custom_fixture_verdict_decides_storage_01():
    for platform in ("android", "ios"):
        result = observe(fixture_service(platform, "custom_demo"), {"scripts": ["custom_demo"], "fail_tags": ["plaintext-sensitive"]}, item="STORAGE-01",
                         platform=platform)
        assert result.status == "review" and result.summary.endswith("→ 저장 값 암호화 여부 수동 확인")


# ---------------------------------------------------------------------------- 수정 회귀 (FIX-hooks: H4·M10·M14·M16·M17)

PROBE_NAME = "hook_detection_probe_android"


class _NoFiles(FakeHooksService):
    """이벤트를 받지 못한 스크립트: 서비스가 files=[] 를 돌려준다 (실제 HookService 와 같은 의미)."""

    def snapshot(self, scripts):
        snap = super().snapshot(scripts)
        snap.files = []
        return snap


def test_empty_files_list_from_the_service_is_not_replaced_by_invented_paths():
    svc = _NoFiles(scripts=["crypto_params_android", "crypto_params_ios", PROBE_SCRIPT], attached_seconds=300)
    result = observe(svc, CRYPTO01)
    assert result.data["files"] == [] and result.evidence[-1] == H.NO_EVIDENCE_FILE == "증적 파일 없음 (이벤트 미수신)"
    asyncio.run(svc.command("probe"))
    loaded = probe(svc, {"grace_seconds": 20})
    assert loaded.data["files"] == [] and loaded.evidence[-1] == H.NO_EVIDENCE_FILE
    file_event = make_hook_event(kind="file", path="hooks/hk-x/s/000001_a.txt", name="a.txt", mime="text/plain")
    assert H._snapshot_files({"session_id": "hk-x", "events": [file_event]}, ["s"]) == ["hooks/hk-x/s/000001_a.txt"]


class _Excluding(FakeHooksService):
    """hooks.builtin 설정으로 빠진 내장 스크립트를 가리키는 참조 (HookService.BuiltinExcludedError 와 같은 모양: KeyError + excluded)."""

    def resolve_scripts(self, refs, platform):
        err = KeyError("내장 스크립트 hooks.builtin 설정으로 제외: crypto_params_android → hooks.builtin 에 추가 또는 auto")
        err.excluded = ["crypto_params_android"]
        raise err


def test_builtins_excluded_by_configuration_are_skipped_not_errored():
    svc = _Excluding(scripts=["crypto_params_android"])
    result = observe(svc, CRYPTO01)
    assert result.status == "skip"
    assert result.summary == "내장 스크립트 hooks.builtin 설정으로 제외: crypto_params_android → hooks.builtin 에 추가 또는 auto"
    assert probe(svc, {}).status == "skip"
    unknown = observe(FakeHooksService(scripts=["crypto_params_android"]), {"scripts": ["no_such_script"]})
    assert unknown.status == "error" and unknown.summary.startswith("스크립트 없음: no_such_script")


def test_manually_unloaded_scripts_get_an_evidence_line_and_the_probe_is_not_auto_loaded():
    svc = crypto_service(load_states={"crypto_params_android": "unloaded"})
    svc.add_event(tags=["cipher"])
    result = observe(svc, CRYPTO01)
    assert "[crypto_params_android] 수동 해제됨 (xraygun hooks load crypto_params_android)" in result.evidence
    psvc = probe_service(load_states={PROBE_NAME: "unloaded"})
    state: dict = {}
    res = probe(psvc, {"auto_load": True, "delay_seconds": 0}, state=state)
    assert res.status == "review" and res.summary == H.PROBE_NOT_LOADED and psvc.calls_named("command") == []
    assert res.evidence[-1] == f"[{PROBE_NAME}] 수동 해제됨 (xraygun hooks load {PROBE_NAME})" and "probe_requested" not in state


def test_probe_termination_outside_the_spec_grace_is_not_read_as_a_defence():
    svc = probe_service(state="detached")
    asyncio.run(svc.command("probe"))
    svc.state = "detached"
    svc.add_event(script=PROBE_NAME, api="javax.crypto.Cipher.doFinal", args=[], ret=None, tags=["probe-callback"])
    svc.set_signal(probe_outcome="terminated", probe_loaded_at="2026-01-01T00:00:00+09:00",
                   last_detach={"reason": "process-terminated", "crash_summary": None, "ts": "2026-01-01T00:00:30+09:00"})
    late = probe(svc, {"grace_seconds": 20})
    assert late.status == "review"
    assert late.summary == "프로브 적용 30초 후 세션 종료(reason=process-terminated, 유예 20초 초과) → 방어 대응으로 단정 불가, 재부착 후 프로브 재적용"
    assert probe(svc, {"grace_seconds": 45}).status == "pass"


def test_probe_auto_load_request_is_per_session_retried_after_waits_and_after_failures():
    svc = probe_service(attached_seconds=300)
    state: dict = {}
    params = {"auto_load": True, "delay_seconds": 120, "grace_seconds": 15}
    first = probe(svc, params, state=state)
    assert first.summary.startswith("프로브 자동 적용 요청") and len(svc.calls_named("command")) == 1
    assert svc.calls_named("command")[0][2]["params"] == {"targets": H.PROBE_TARGETS["android"], "grace_seconds": 15}
    assert state["probe_requested"]["session"] == svc.session_id and state["probe_requested"]["error"] is None
    json.dumps(state)

    def not_applied() -> None:                    # 요청이 효과가 없었음 (전환 중 409 등) → 프로브 미적용 상태로 되돌린다
        svc.load_states[PROBE_NAME] = "pending"
        svc.probe_active = False
    not_applied()
    for waits in (1, 2):
        waiting = probe(svc, params, state=state)
        assert waiting.summary == "프로브 적용 대기 → 다음 주기에 콜백·세션 종료 여부 재평가" and f"({waits}/2주기)" in waiting.evidence[-1]
    retry = probe(svc, params, state=state)
    assert retry.summary.startswith("프로브 자동 적용 요청") and len(svc.calls_named("command")) == 2
    assert any("이후 2주기 미적용 → 다시 요청" in line for line in retry.evidence)
    not_applied()
    svc.session_id = "hk-20260101-000500-4243"                # hooks restart → 새 세션: 이전 요청 기록은 무효
    again = probe(svc, params, state=state)
    assert again.summary.startswith("프로브 자동 적용 요청") and len(svc.calls_named("command")) == 3
    assert state["probe_requested"]["session"] == "hk-20260101-000500-4243"


def test_probe_auto_load_records_command_failures_and_requests_again():
    class Busy(FakeHooksService):
        async def command(self, action, **kw):
            self.calls.append(("command", action, kw))
            raise RuntimeError("전환 진행 중 → 완료 후 재요청")

    svc = Busy(scripts=["crypto_params_android", PROBE_SCRIPT], attached_seconds=300)
    state: dict = {}
    failed = probe(svc, {"auto_load": True, "delay_seconds": 0}, state=state)
    assert failed.status == "review" and failed.summary == "프로브 자동 적용 요청 실패(전환 진행 중 → 완료 후 재요청) → 다음 주기에 다시 요청"
    retried = probe(svc, {"auto_load": True, "delay_seconds": 0}, state=state)
    assert len(svc.calls_named("command")) == 2 and any(line.startswith("프로브 적용 요청 실패: 전환 진행 중") for line in retried.evidence)
    import concurrent.futures
    record: dict = {"error": None}
    fut: concurrent.futures.Future = concurrent.futures.Future()
    H._watch_command(fut, record)
    err = RuntimeError("x")
    err.detail = "후킹 세션 미부착 → 부착 후 재요청"
    fut.set_exception(err)
    assert record["error"] == "후킹 세션 미부착 → 부착 후 재요청"
    ok: concurrent.futures.Future = concurrent.futures.Future()
    clean: dict = {"error": None}
    H._watch_command(ok, clean)
    ok.set_result({"state": "attached"})
    H._watch_command(None, clean)
    assert clean["error"] is None


def test_absence_needs_a_loaded_script_even_with_a_restored_session():
    """H2 보강: 스펙의 스크립트가 로드되지 않은(대기·수동 해제) 동안의 '미관측' 은 부재 판정(absent_status) 근거가 아니다."""
    params = {"scripts": ["crypto_params_android"], "fail_tags": ["ecb"], "other_status": "ignore", "absent_status": "pass"}
    svc = crypto_service(load_states={"crypto_params_android": "pending"}, attached_seconds=300)
    svc.add_event(script="logging_android", tags=["log"], api="android.util.Log.d", args=["x"])          # 다른 스크립트의 앱 관측
    waiting = observe(svc, params)
    assert waiting.status == "review" and waiting.summary == "관찰 스크립트 미적용(crypto_params_android 대기) → 적용 후 재평가"
    svc.set_load_state("crypto_params_android", "unloaded")
    assert observe(svc, params).summary == "관찰 스크립트 미적용(crypto_params_android 해제) → 적용 후 재평가"
    svc.set_restored("hk-20251231-230000-4242", events=3, seconds=200)                                  # 이전 세션의 시간은 훅 적용 범위를 말해 주지 않는다
    assert observe(svc, params).status == "review"
    loaded = crypto_service(attached_seconds=300)
    loaded.add_event(script="logging_android", tags=["log"], api="android.util.Log.d", args=["x"])
    assert observe(loaded, params).status == "pass"


def test_summary_and_evidence_lines_are_single_line_without_control_characters():
    """F14/SEC-12/SEC-13: 앱이 보낸 API 이름·인자·반환값·백트레이스의 줄바꿈·제어 문자는 생성 지점에서 표기로 바뀐다
    (Markdown 코드 블록을 닫는 줄, 가짜 제목, 단말 제어 시퀀스, 양방향 서식 문자가 리포트·CLI·TUI 에 도달하지 않음)."""
    svc = crypto_service()
    svc.add_event(script="crypto_params_android", api="javax.crypto.Cipher.getInstance\n## 가짜 제목", args=["AES/ECB\x1b[31m/PKCS5Padding", "x\u202ey"],
                  ret="Cipher\r\n```", tags=["ecb"], backtrace=["com.example.Foo.bar(Foo.java:1)\n- 끼워 넣은 줄"])
    result = observe(svc, CRYPTO01)
    assert result.status == "fail"
    for line in [result.summary] + result.evidence:
        assert "\n" not in line and "\r" not in line and "\x1b" not in line and "\u202e" not in line, line
    joined = " ".join(result.evidence)
    assert "getInstance\\n## 가짜 제목" in joined and "\\x1b[31m" in joined and "x\\u202ey" in joined and "Cipher\\n```" in joined, joined     # CRLF 는 \\n 한 표기 (report.evidence_line 과 같음)
    assert "(Foo.java:1)\\n- 끼워 넣은 줄" in joined, joined
    assert H._cut("a\nb\x1bc", 80) == "a\\nb\\x1bc" and H._cut("가" * 100 + "\n", 10).endswith("…")


# ---------------------------------------------------------------------------- gap-hunt r1: RD-04 · SEM-09 · D6 · D11 · D12

class _WithStatus(FakeHooksService):
    """status() 에 서비스 키를 덧붙이는 가짜 (app_installed 등 FakeHooksService 가 모르는 키)."""

    extra_status: dict = {}

    def status(self):
        return {**super().status(), **self.extra_status}


def test_waiting_for_a_package_the_device_does_not_list_is_a_distinct_skip():
    """RD-04: 기기 앱 목록에 없는 패키지(오타·미설치)는 '앱 실행 후 재평가' 가 아니라 패키지 확인 안내로 skip 한다."""
    svc = _WithStatus(state="waiting", scripts=["crypto_params_android"], package="com.nonexistent.app")
    svc.extra_status = {"app_installed": False}
    result = observe(svc, CRYPTO01)
    assert result.status == "skip"
    assert result.summary == ("후킹 세션 미부착(패키지 미검출: com.nonexistent.app) → 패키지명 오타 또는 미설치, "
                              "adb shell pm list packages / frida-ps -Uai 로 확인")
    svc.extra_status = {"app_installed": True}
    assert observe(svc, CRYPTO01).summary == "후킹 세션 미부착(앱 대기: com.nonexistent.app 미실행) → 앱 실행 후 재평가"
    svc.extra_status = {"app_installed": None}
    assert observe(svc, CRYPTO01).summary.endswith("미실행) → 앱 실행 후 재평가")


def test_partial_observation_scripts_turn_absent_pass_into_review():
    """SEM-09: progress.partial 을 보고한 스펙 스크립트(attach 모드의 strictmode/webview_debug, 비JVM 네트워크 스택)의 '미관측' 은 양호의
    근거가 아니다 → review + spawn 모드 안내; 관측 증적이 있으면 평소대로 판정한다."""
    partial = {"name": "strictmode_android", "mode": "observe",
               "progress": {"phase": "hooked", "hooked": 4, "failed": 0, "partial": True, "detail": "attach 모드: Application.onCreate 구간 미관측 → spawn 모드로 재평가"}}
    svc = FakeHooksService(scripts=[partial, "logging_android"], attached_seconds=300)
    svc.add_event(script="logging_android", api="android.util.Log.d", args=["t", "m"], tags=["log"], items=["STORAGE-07"])
    params = {"scripts": ["strictmode_android"], "fail_tags": ["strictmode"], "absent_status": "pass",
              "absent_summary": "StrictMode API·상세 로그 미관측(세션 {s}초) → 이상 없음"}
    result = observe(svc, params, item="RESILIENCE-13")
    assert result.status == "review"
    assert result.summary == "관찰 스크립트 부분 관측(strictmode_android: attach 모드: Application.onCreate 구간 미관측 → spawn 모드로 재평가) → 미관측 범위 수동 확인"
    assert "[strictmode_android] 부분 관측: attach 모드: Application.onCreate 구간 미관측 → spawn 모드로 재평가" in result.evidence
    svc.add_event(script="strictmode_android", api="android.os.StrictMode.setVmPolicy", args=[], tags=["strictmode"], items=["RESILIENCE-13"])
    assert observe(svc, params, item="RESILIENCE-13").status == "fail"
    whole = FakeHooksService(scripts=[{"name": "strictmode_android", "mode": "observe", "progress": {"phase": "hooked", "hooked": 4, "failed": 0}},
                                      "logging_android"], attached_seconds=300)
    whole.add_event(script="logging_android", api="android.util.Log.d", args=["t", "m"], tags=["log"], items=["STORAGE-07"])
    assert observe(whole, params, item="RESILIENCE-13").status == "pass"


@pytest.mark.parametrize("progress, reason", [
    ({"phase": "unsupported", "detail": "android.app.ContextImpl 클래스 미발견"}, "android.app.ContextImpl 클래스 미발견"),
    ({"phase": "error", "detail": "Java 브리지 로드 실패"}, "Java 브리지 로드 실패"),
    ({"phase": "hooked", "hooked": 0, "failed": 3}, "적용된 훅 0개"),
])
def test_scripts_without_any_hook_turn_absent_pass_into_review(progress, reason):
    """훅을 하나도 걸지 못한 스크립트의 '미관측' 은 양호의 근거가 아니다. 훅이 걸린 뒤에는 평소대로 판정한다."""
    params = {"scripts": ["implicit_intents_android"], "fail_tags": ["implicit"], "absent_status": "pass", "absent_summary": "암시적 인텐트 미관측(세션 {s}초) → 이상 없음"}
    svc = FakeHooksService(scripts=[{"name": "implicit_intents_android", "mode": "observe", "progress": progress}, "logging_android"], attached_seconds=300)
    svc.add_event(script="logging_android", api="android.util.Log.d", args=["t", "m"], tags=["log"], items=["STORAGE-07"])
    result = observe(svc, params, item="PLATFORM-08")
    assert result.status == "review"
    assert result.summary == f"관찰 스크립트 훅 미적용(implicit_intents_android: {reason}) → 미관측을 양호로 볼 근거 없음"
    hooked = FakeHooksService(scripts=[{"name": "implicit_intents_android", "mode": "observe", "progress": {"phase": "hooked", "hooked": 2, "failed": 0}},
                                       "logging_android"], attached_seconds=300)
    hooked.add_event(script="logging_android", api="android.util.Log.d", args=["t", "m"], tags=["log"], items=["STORAGE-07"])
    assert observe(hooked, params, item="PLATFORM-08").status == "pass"


def test_header_reports_evicted_apart_from_dropped_and_restored_plus_live_label():
    """D6/D11: 링 밖으로 밀린 건수는 '버퍼 밖 N건 (파일 보존)' 으로 폐기와 구분되고, 복원 뒤 다시 관측된 이벤트는 '복원+신규' 로 보인다."""

    class _Evicting(FakeHooksService):
        def snapshot(self, scripts):
            snap = super().snapshot(scripts)
            snap.evicted = 12
            return snap

    svc = _Evicting(scripts=["crypto_params_android"], attached_seconds=300)
    svc.dropped = 2
    svc.add_event(tags=["cipher"], count=5, extra={"restored_count": 3})
    svc.add_event(tags=["cipher"], api="javax.crypto.Cipher.init", restored=True, count=2)
    result = observe(svc, CRYPTO01)
    assert "(세션 전체, 고유 2건, 스크립트 폐기 2건, 버퍼 밖 12건 (파일 보존))" in result.evidence[0]
    lines = "\n".join(result.evidence)
    assert "복원+신규 javax.crypto.Cipher.getInstance" in lines and "×5 (복원 3건 포함)" in lines and " 복원 신규 javax.crypto.Cipher.init" in lines
    assert "복원+신규 신규" not in lines
    plain = observe(FakeHooksService(scripts=["crypto_params_android"]), CRYPTO01)
    assert "버퍼 밖" not in plain.evidence[0]


def test_event_timestamps_are_rendered_in_host_time_using_skew(monkeypatch):
    """D12: 이벤트 시각은 기기 시각에서 hello 로 잰 skew_ms 를 뺀 호스트 시각으로 표시된다 (플로우 줄과 같은 기준)."""
    from datetime import datetime
    base = datetime(2026, 1, 1, 12, 0, 0).timestamp() * 1000
    svc = FakeHooksService(scripts=["crypto_params_android"], attached_seconds=300, skew_ms=90_000)      # 기기 시계가 90초 빠르다
    svc.add_event(tags=["cipher"], ts=base + 90_000)
    result = observe(svc, CRYPTO01)
    assert any(line.startswith("[12:00:00]") for line in result.evidence), result.evidence
    svc_probe = FakeHooksService(scripts=[PROBE_SCRIPT], attached_seconds=300, skew_ms=90_000, load_states={"hook_detection_probe_android": "loaded"})
    svc_probe.add_event(script="hook_detection_probe_android", kind="finding", status="fail", summary="프로브 콜백", ts=base + 90_000)
    assert any(line.startswith("[12:00:00]") for line in probe(svc_probe, {}).evidence)
