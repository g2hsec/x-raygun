"""리포트 회귀 테스트 (RPT-01): 여러 줄 비고의 목록 구조 보존, 자동 점검 요약 병기, 오류 항목 절, JSON 필드."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import json
import re

from xraygun.checklist import load_checklist
from xraygun.engine import Engine
from xraygun.models import Status, Target
from xraygun.report import enrich_snapshot, render_json, render_markdown

FIXTURE = ROOT / "tests" / "fixtures" / "cli_checklist.yaml"


def snapshot_with_states():
    engine = Engine(load_checklist(str(FIXTURE)), Target(platform="android", package="com.example.demoapp", device="demo"),
                    run_on_start=False)
    engine._apply_platform_na()
    fail = engine.states["STORAGE-01"]
    fail.status, fail.locked, fail.note_manual = Status.FAIL, True, True
    fail.note = "1행 | 파이프\n2행: ```\n\n3행"
    fail.auto_summary = "[source.grep] 하드코딩된 시크릿 추정 문자열 발견 (2건) → 자격증명 노출"
    fail.evidence = ["[source.grep] 하드코딩 (t)", "  [시크릿 상수 정의] src/A.java:3: apiKey = \"...\""]
    fail.updated_by, fail.updated_at = "assessor", "2026-01-01T10:00:00+09:00"
    review = engine.states["STORAGE-02"]
    review.status, review.note, review.auto_summary = Status.REVIEW, "[adb.x] 확인 필요 → 수동", "[adb.x] 확인 필요 → 수동"
    err = engine.states["RESILIENCE-01"]
    err.status, err.note, err.auto_summary = Status.ERROR, "점검 실행 오류: adb 미설치", "점검 실행 오류: adb 미설치"
    err.evidence = ["Traceback: ...", "AdbError: adb 명령 없음"]
    return engine.snapshot()


def test_multiline_note_is_rendered_as_blockquote_inside_list_item():
    md = render_markdown(snapshot_with_states())
    detail = md[md.index("## 취약/확인필요 항목 상세"):]
    assert "- 비고:\n  > 1행 | 파이프\n  > 2행: ```\n  >\n  > 3행\n" in detail
    assert "\n2행: ```\n" not in detail                          # 목록 밖으로 새는 원문 줄 없음
    assert "- 자동 점검 요약: [source.grep] 하드코딩된 시크릿 추정 문자열 발견 (2건) → 자격증명 노출" in detail
    assert "- 수동 판정 고정: 자동 점검 결과가 판정을 덮어쓰지 않음" in detail
    # 자동 요약과 비고가 같으면 한 번만 표시
    review_block = detail[detail.index("STORAGE-02"):detail.index("## 오류 항목")]
    assert review_block.count("[adb.x] 확인 필요 → 수동") == 1 and "자동 점검 요약" not in review_block
    # 표 셀은 한 줄로 접힘
    table_row = next(l for l in md.splitlines() if l.startswith("| STORAGE-01 |"))
    assert "1행 \\| 파이프 2행: ```  3행 |" in table_row and "\n" not in table_row


def test_error_items_have_their_own_section():
    md = render_markdown(snapshot_with_states())
    assert "## 오류 항목 (자동 점검 실행 실패)" in md
    section = md[md.index("## 오류 항목"):]
    assert "### [오류] RESILIENCE-01" in section and "- 비고: 점검 실행 오류: adb 미설치" in section
    assert "AdbError: adb 명령 없음" in section
    assert "⚠" not in md and not re.search(r"(합니다|습니다|세요)", md)


def test_json_report_exposes_note_fields():
    data = json.loads(render_json(snapshot_with_states()))
    item = next(it for it in data["items"] if it["id"] == "STORAGE-01")
    assert item["note_manual"] is True and item["auto_summary"].startswith("[source.grep]") and item["locked"] is True
    err = next(it for it in data["items"] if it["id"] == "RESILIENCE-01")
    assert err["status"] == "error" and err["note_manual"] is False


def test_report_without_fail_or_error_items_has_no_detail_sections():
    engine = Engine(load_checklist(str(FIXTURE)), Target(platform="android", package="com.example.demoapp", device="demo"),
                    run_on_start=False)
    engine._apply_platform_na()
    md = render_markdown(engine.snapshot())
    assert "## 취약/확인필요 항목 상세" not in md and "## 오류 항목" not in md


# ---------------------------------------------------------------------------- 강화 3차: 증적 120줄·표준 링크·점검 환경/아티팩트·이력

from xraygun.report import (HOOK_EMPTY_KO, hook_empty_text, pinning_rows, transport_label, EVIDENCE_LINE_LIMIT, REPORT_FORMAT_VERSION, artifact_lines, environment_lines, report_dict)


def _rich_snapshot(evidence_lines: int = 150):
    snap = snapshot_with_states()
    item = next(it for it in snap["items"] if it["id"] == "STORAGE-01")
    item["state"]["evidence"] = [f"[source.grep] 줄 {i}" for i in range(evidence_lines)]
    item["state"]["history"] = [
        {"ts": "2026-01-01T09:00:00+09:00", "status": "fail", "by": "auto(startup)", "note": "[source.grep] x", "kind": "auto"},
        {"ts": "2026-01-01T09:10:00+09:00", "status": "fail", "by": "assessor", "note": "실증 확인", "kind": "manual"},
        {"ts": "2026-01-01T09:20:00+09:00", "status": "fail", "by": "assessor", "note": "실증 확인", "kind": "confirm"},
        {"ts": "2026-01-01T09:30:00+09:00", "status": "fail", "by": "assessor", "note": "키 회전 요청\n2행", "kind": "note"},
        {"ts": "2025-12-31T09:00:00+09:00", "status": "pass", "by": "cli", "note": "이전 형식"},          # kind 없음 → 제외
    ]
    err = next(it for it in snap["items"] if it["id"] == "RESILIENCE-01")
    err["state"]["evidence"] = [f"오류 줄 {i}" for i in range(130)]
    err["state"]["history"] = [{"ts": "2026-01-02T09:00:00+09:00", "status": "error", "by": "cli", "note": "재시도 예정", "kind": "note"}]
    snap["device"] = {"connected": False, "detail": "기기 미연결 또는 상태 비정상 (adb get-state: error: no devices)",
                      "since": "2026-01-01T10:00:00+09:00"}
    snap["environment"] = {"check": "adb.device_info", "status": "review", "summary": "기기·앱 프로세스 정보 수집 완료 → 판정 없음",
                           "evidence": ["ro.product.model=Pixel 7", "ro.build.version.release=14", "앱 프로세스: 실행 중 (pid 1234)"],
                           "props": {"ro.product.model": "Pixel 7"}, "backend": "adb -s 1A2B", "ts": "2026-01-01T09:00:00+09:00"}
    snap["artifact"] = {"path": "/work/app.apk", "name": "app.apk", "kind": "apk", "exists": True, "sha256": "ab" * 32,
                        "size": 12345678, "mtime": "2026-01-01T08:00:00+09:00", "version": "1.4.2", "version_code": 142,
                        "version_source": "manifest", "package": "com.example.demoapp", "collected_at": "2026-01-01T09:00:00+09:00",
                        "signer": {"sha256": "cd" * 32, "dn": "CN=Example", "schemes": ["v2", "v3"]}, "min_sdk": 24,
                        "target_sdk": 34, "debuggable": False, "notes": ["artifact.json 의 sha256·경로가 현재 산출물과 불일치 → xraygun pull 재실행 시 갱신"]}
    return snap


def test_markdown_evidence_is_capped_at_120_lines_with_json_marker():
    md = render_markdown(_rich_snapshot())
    detail = md[md.index("### [취약] STORAGE-01"):md.index("### [확인필요] STORAGE-02")]
    assert EVIDENCE_LINE_LIMIT == 120
    assert "[source.grep] 줄 119" in detail and "[source.grep] 줄 120" not in detail
    assert "```\n(외 30줄, JSON 리포트 참조)\n" in detail
    error_block = md[md.index("### [오류] RESILIENCE-01"):]
    assert "오류 줄 119" in error_block and "오류 줄 120" not in error_block and "(외 10줄, JSON 리포트 참조)" in error_block
    short = render_markdown(_rich_snapshot(evidence_lines=100))
    assert "JSON 리포트 참조" not in short[short.index("### [취약] STORAGE-01"):short.index("### [확인필요] STORAGE-02")]
    data = json.loads(render_json(_rich_snapshot()))
    assert len(next(it for it in data["items"] if it["id"] == "STORAGE-01")["evidence"]) == 150     # JSON 은 전체


def test_markdown_standard_mapping_carries_urls():
    md = render_markdown(_rich_snapshot())
    detail = md[md.index("### [취약] STORAGE-01"):md.index("### [확인필요] STORAGE-02")]
    mapping = next(l for l in detail.splitlines() if l.startswith("- 표준 매핑: "))
    assert "[MASVS-STORAGE-1](https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-1/)" in mapping
    assert re.search(r"\[MASWE-0004\]\(https://mas\.owasp\.org/MASWE/[^)]+/MASWE-0004/\) \(.+?\)", mapping)
    assert "[M9](https://owasp.org/www-project-mobile-top-10/2023-risks/m9-insecure-data-storage.html) (Insecure Data Storage)" in mapping
    assert "[M1](https://owasp.org/www-project-mobile-top-10/2023-risks/m1-improper-credential-usage.html)" in mapping
    assert "⚠" not in md and not re.search(r"(합니다|습니다|세요)", md)


def test_markdown_header_has_device_environment_and_artifact_sections():
    md = render_markdown(_rich_snapshot())
    head = md[:md.index("## 요약")]
    assert "- 기기: 연결 해제 (기기 미연결 또는 상태 비정상 (adb get-state: error: no devices), 2026-01-01T10:00:00+09:00 부터)" in head
    env = head[head.index("## 점검 환경"):head.index("## 아티팩트")]
    assert "- 수집: [adb.device_info] 기기·앱 프로세스 정보 수집 완료 → 판정 없음 (2026-01-01T09:00:00+09:00)" in env
    assert "- 백엔드: adb -s 1A2B" in env and "ro.product.model=Pixel 7" in env and "앱 프로세스: 실행 중 (pid 1234)" in env
    art = head[head.index("## 아티팩트"):]
    assert "- 파일: /work/app.apk (존재, 종류 apk)" in art and f"- sha256: {'ab' * 32}" in art
    assert "- 크기: 12,345,678 bytes" in art and "- 버전: 1.4.2 (versionCode 142) / 출처 manifest" in art
    assert "- 패키지: com.example.demoapp" in art and f"sha256={'cd' * 32}" in art and "schemes=['v2', 'v3']" in art
    assert "- minSdk: 24" in art and "- targetSdk: 34" in art and "- debuggable: False" in art
    assert "- 참고: artifact.json 의 sha256·경로가 현재 산출물과 불일치" in art
    # 수집 전(없음)에는 절을 만들지 않는다
    plain = snapshot_with_states()
    plain["device"], plain["environment"], plain["artifact"] = None, None, None
    md_plain = render_markdown(plain)
    assert "## 점검 환경" not in md_plain and "## 아티팩트" not in md_plain and "- 기기:" not in md_plain
    assert environment_lines({}) == [] and artifact_lines(None) == []
    connected = snapshot_with_states()
    assert "- 기기: 연결됨 (demo(시뮬레이션)" in render_markdown(connected)       # 엔진 스냅샷 기본 (demo 백엔드)


def test_markdown_item_sections_list_confirm_and_note_history_only():
    md = render_markdown(_rich_snapshot())
    detail = md[md.index("### [취약] STORAGE-01"):md.index("### [확인필요] STORAGE-02")]
    hist = detail[detail.index("- 이력:"):detail.index("증적:")]
    lines = [l for l in hist.splitlines() if l.startswith("  - ")]
    assert lines == ["  - 2026-01-01T09:20:00+09:00 assessor 판정 확정 [취약]: 실증 확인",
                     "  - 2026-01-01T09:30:00+09:00 assessor 비고 [취약]: 키 회전 요청 2행"]
    assert "auto(startup)" not in hist and "수동 판정 [취약]" not in hist and "이전 형식" not in hist
    error_block = md[md.index("### [오류] RESILIENCE-01"):]
    assert "  - 2026-01-02T09:00:00+09:00 cli 비고 [오류]: 재시도 예정" in error_block
    review_block = md[md.index("### [확인필요] STORAGE-02"):md.index("## 오류 항목")]
    assert "- 이력:" not in review_block


def test_json_report_includes_environment_artifact_device_and_engine():
    snap = _rich_snapshot()
    data = report_dict(snap)
    assert data["format_version"] == REPORT_FORMAT_VERSION == 3
    assert data["device"] == snap["device"] and data["environment"] == snap["environment"] and data["artifact"] == snap["artifact"]
    assert data["engine"] == snap["engine"]
    item = next(it for it in data["items"] if it["id"] == "STORAGE-01")
    assert [h["kind"] for h in item["history"] if "kind" in h] == ["auto", "manual", "confirm", "note"]
    assert item["standards"]["maswe"][0]["url"].startswith("https://mas.owasp.org/MASWE/")
    assert json.loads(render_json(snap))["artifact"]["sha256"] == "ab" * 32


# ---------------------------------------------------------------------------- P12: 후킹 관찰·트래픽 요약·수동 지정 증적 (REPORT_FORMAT_VERSION 3)

from xraygun.report import (PIN_KIND_KO, PIN_MISSING_SUFFIX, annotate_pins, hooks_lines, marker_clock, pinned_lines, pinning_lines,  # noqa: E402
                           session_markers_text, traffic_lines, traffic_report)

sys.path.insert(0, str(ROOT / "tests"))
from fakes import FakeFlowService, FakeHooksService, make_flow, make_hook_event, make_session, make_script  # noqa: E402

POLITE = re.compile(r"[가-힣](합니다|습니다|입니다|세요|십시오)")
BAD_ARROWS = re.compile("[←↔⇒]|->|=>")


def _hooks_status() -> dict:
    svc = FakeHooksService(
        scripts=[make_script(name="crypto_params_android", items=["CRYPTO-01", "CRYPTO-02"]),
                 make_script(name="hook_detection_probe_android", mode="probe"),
                 make_script(name="bypass_root_custom", mode="technique", origin="project", items=["RESILIENCE-01"]),
                 make_script(name="custom_demo", mode="custom", origin="project", items=["STORAGE-01"])],
        events=[make_hook_event(), make_hook_event(kind="file", script="custom_demo", name="dump.txt", mime="text/plain",
                                                    path="hooks/hk-20260101-000000-4242/custom_demo/000002_dump.txt")],
        bypass_active=["bypass_root_custom"], restored_from="hk-20260101-000000-1111", restored_events=7, skew_ms=120)
    svc.set_signal(reconnects=2)
    status = svc.status()
    status["detached"] = {"reason": "process-terminated", "reason_ko": "프로세스 종료",
                          "crash": {"summary": "SIGABRT in libart.so", "report_file": "hooks/hk-20260101-000000-4242/crash_20260101-010203.txt"},
                          "ts": "2026-01-01T01:02:03+09:00"}
    for s in status["scripts"]:
        if s["name"] == "bypass_root_custom":
            s["loaded_at"] = "2026-01-01T00:30:00+09:00"
    return status


SESSION_MARKERS = [{"kind": "consent", "label": "동의", "ts": "2026-01-01T01:10:00+09:00"},
                   {"kind": "phase", "label": "로그인", "ts": "2026-01-01T01:12:00+09:00"}]      # 활성 세션의 flows mark 마커 (E2E-03)


def _traffic_status(*, with_lists: bool = True) -> dict:
    sessions = [make_session(id="cap-20260101-000000", name="1단계 CA 미설치", ca_trust="none", ended="2026-01-01T00:20:00+09:00",
                             ended_reason="operator", flows=12, tls_failures=4, hook_session_id="hk-20260101-000000-4242",
                             started="2026-01-01T00:00:00+09:00"),
                make_session(id="cap-20260101-003000", name="2단계 사용자 CA", ca_trust="user", tweaks=["trust-user-certs-module"],
                             bypass_active=["bypass_root_custom"], ended="2026-01-01T00:50:00+09:00", ended_reason="replaced", flows=20,
                             tls_failures=0, started="2026-01-01T00:30:00+09:00"),
                make_session(id="cap-20260101-010000", name="3단계 시스템 CA", ca_trust="system", tls_floor_lowered=True, flows=31,
                             tls_failures=2, started="2026-01-01T01:00:00+09:00", markers=list(SESSION_MARKERS))]
    svc = FakeFlowService(
        flows=[make_flow(session="cap-20260101-010000", tags=["decrypted", "jwt", "pii"], sensitive_hits=["[휴대폰번호] 요청 본문"]),
               make_flow(session="cap-20260101-010000", kind="tls_failed", host="pinned.demo.test"),
               make_flow(session="cap-20260101-010000", scheme="http", host="cdn.demo.test", path="/config.json", tags=["cleartext", "plaintext_json"]),
               make_flow(session="cap-20260101-010000", host="app-measurement.com", host_class="third_party_sdk", attribution="probable",
                         tags=["decrypted", "third_party", "marker"], markers=["marker:1 (urlencoded)"]),
               make_flow(session="cap-20260101-010000", host="203.0.113.9", host_class="ip_literal", attribution="weak",
                         tags=["decrypted", "ip_literal", "token_in_url", "tls_legacy"]),
               make_flow(session="cap-20260101-010000", kind="tcp", host="telemetry.demo.test", port=8081, scheme="http", tags=["cleartext"])],
        sessions=sessions, active="cap-20260101-010000")
    status = svc.status()
    if with_lists:
        status["session_list"] = [s.to_dict() for s in svc.sessions()]
        status["host_rows"] = svc.hosts()
        status["import_list"] = [{"kind": "har", "file": "/work/capture.har", "imported": 24, "ts": "2026-01-01T01:05:00+09:00"},
                                 {"kind": "burp_xml", "file": "/work/items.xml", "imported": 3, "ts": "2026-01-01T01:06:00+09:00"}]
    return status


def _pinning_items() -> list[dict]:
    """NETWORK-04/05/06 의 flow.pinning 결과 (각 항목은 자기 단계 세션을 평가, 세션별 이력 공유)."""
    by_session = {"cap-20260101-000000": {"api.demo.test": "pass", "pinned.demo.test": "pass"},
                  "cap-20260101-010000": {"api.demo.test": "fail", "pinned.demo.test": "pass"}}
    trust = {"cap-20260101-000000": "none", "cap-20260101-010000": "system"}
    out = []
    for item_id, session in (("NETWORK-04", "cap-20260101-000000"), ("NETWORK-05", None), ("NETWORK-06", "cap-20260101-010000")):
        data = {"session": session, "flows": 3, "counts": {}, "flow_ids": [], "hosts": ["api.demo.test"], "files": ["flows/flows.jsonl"],
                "pinning_by_session": by_session, "pinning_trust": trust}
        out.append({"id": item_id, "state": {"results": {"flow.pinning": {"status": "fail" if item_id == "NETWORK-06" else "review",
                                                                           "summary": "x", "evidence": [], "data": data}}}})
    return out


def _p12_snapshot() -> dict:
    snap = _rich_snapshot()
    snap["hooks"] = _hooks_status()
    snap["traffic"] = _traffic_status()
    snap["items"] += [dict(it, group="NETWORK", group_title="네트워크", title=f"피닝 {it['id']}", severity="high", method="auto",
                           platform=["android"], state=dict(it["state"], status="review", note="", history=[], evidence=[]),
                           checks=[{"name": "flow.pinning"}]) for it in _pinning_items()]
    item = next(it for it in snap["items"] if it["id"] == "STORAGE-01")
    item["state"]["pinned"] = [
        {"kind": "flow", "ref": "f-0123456789ab", "label": "PUT https://api.demo.test/v1/profile → 200", "note": "프로필 갱신 요청",
         "ts": "2026-01-01T09:40:00+09:00", "by": "manual"},
        {"kind": "hook", "ref": "hk-20260101-000000-4242:3", "label": "[custom_demo] putString(auth_token)", "note": "",
         "ts": "2026-01-01T09:41:00+09:00", "by": "manual"}]
    return snap


def test_report_format_version_is_3_and_sections_render_between_artifact_and_summary():
    assert REPORT_FORMAT_VERSION == 3
    md = render_markdown(_p12_snapshot())
    art, hooks, traffic, summary = md.index("## 아티팩트"), md.index("## 후킹 관찰"), md.index("## 트래픽 요약"), md.index("## 요약")
    assert art < hooks < traffic < summary
    hook_section = md[hooks:traffic]
    assert "- 세션: hk-20260101-000000-4242 (기기 demo Android 14, 모드 attach, 부착 " in hook_section
    assert "종료 2026-01-01T01:02:03+09:00, 재부착 2회)" in hook_section
    assert "- Frida: 호스트 17.26.2 / 기기 17.26.2 (일치), 런타임 QJS" in hook_section
    assert "- 스크립트 4개 (관측 1, 프로브 1, 우회 1, 사용자 1)" in hook_section
    assert "| 스크립트 | 출처 | 모드 | 상태 | 이벤트 | 오류 | 연결 항목 |" in hook_section
    assert "| crypto_params_android | 내장 | 관측 | 로드됨 | 1 | 0 | CRYPTO-01, CRYPTO-02 |" in hook_section
    assert "| bypass_root_custom | 프로젝트 | 우회 | 로드됨 | 0 | 0 | RESILIENCE-01 |" in hook_section
    assert "- 우회 스크립트 적용 구간: bypass_root_custom 2026-01-01T00:30:00+09:00 부터 진행 중 까지" in hook_section
    assert ("- 세션 종료 이력: 2026-01-01T01:02:03+09:00 프로세스 종료 SIGABRT in libart.so "
            "(크래시 보고 hooks/hk-20260101-000000-4242/crash_20260101-010203.txt)") in hook_section
    assert "- 복원 세션: hk-20260101-000000-1111 (7건, " in hook_section and "시간 전)" in hook_section
    assert "- 기기·호스트 시각 차이: 120ms" in hook_section
    assert "- 증적: hooks/hk-20260101-000000-4242/ (jsonl 2개, 파일 1개)" in hook_section
    traffic_section = md[traffic:summary]
    assert "- 캡처 세션 3개" in traffic_section
    assert ("| 세션 | 앱 | 기기 | 프록시 | 전송 | CA 신뢰 | TLS 하한 하향 | 기기 신뢰 변경 | 우회 스크립트 | 후킹 세션 | 누적 플로우 | TLS 실패 | 마커 | 시작 "
            "| 종료 (사유) |") in traffic_section          # D10: 세션 열은 누적 수신 건수, 아래 '플로우 N건' 은 보관 중인 건수; E2E-03: 마커 열
    assert ("| cap-20260101-000000 | com.example.demoapp | demo | mitmproxy 127.0.0.1:8080 | USB(adb reverse) | 미설치 | - | 없음 | 없음 | "
            "hk-20260101-000000-4242 | 12 | 4 | - | 2026-01-01T00:00:00+09:00 | 2026-01-01T00:20:00+09:00 (점검자 종료) |") in traffic_section
    assert ("| cap-20260101-003000 | com.example.demoapp | demo | mitmproxy 127.0.0.1:8080 | USB(adb reverse) | 사용자 저장소 | - | trust-user-certs-module | "
            "bypass_root_custom | - | 20 | 0 | - | 2026-01-01T00:30:00+09:00 | 2026-01-01T00:50:00+09:00 (교체) |") in traffic_section
    markers = session_markers_text(SESSION_MARKERS)
    assert markers.startswith("consent 동의 ") and "; phase 로그인 " in markers
    assert ("| cap-20260101-010000 | com.example.demoapp | demo | mitmproxy 127.0.0.1:8080 | USB(adb reverse) | 시스템 저장소 | 예 | 없음 | 없음 | - | 31 | 2 | "
            f"{markers} | 2026-01-01T01:00:00+09:00 | 진행 중 |") in traffic_section
    assert "- 플로우 6건 (HTTP 4, WebSocket 0, TLS 실패 1, TLS 협상 0, TCP 1) / 귀속 확정 0 · 높음 4 · 중간 1 · 낮음 1 · 제외 0" in traffic_section
    assert "| 호스트 | 분류 | 건수 | 복호화 | 핸드셰이크 실패 | 평문 | 민감 | 최초 | 최근 |" in traffic_section
    assert "| api.demo.test | 1차 | 1 | 1 | 0 | 0 | 1 | " in traffic_section
    assert "| app-measurement.com | 제3자 SDK | 1 | 1 | 0 | 0 | 1 | " in traffic_section
    assert "(상위 30, 1차 도메인 우선)" in traffic_section
    # U16: 제목 한 줄 + 호스트별 하위 항목 (호스트마다 39자 접두를 반복하지 않는다)
    assert traffic_section.count("- 피닝 평가 (1차 도메인별, 항목별 평가 세션 기준):") == 1
    assert ("- 피닝 평가 (1차 도메인별, 항목별 평가 세션 기준):\n"
            "  - api.demo.test: ca_trust=none 양호 (세션 cap-20260101-000000) / "
            "ca_trust=user 미관측 / ca_trust=system 취약 (세션 cap-20260101-010000) → 피닝 미적용 또는 우회 가능 (복호화 관측)\n"
            "  - pinned.demo.test: ca_trust=none 양호 (세션 cap-20260101-000000) / "
            "ca_trust=user 미관측 / ca_trust=system 양호 (세션 cap-20260101-010000) → 피닝 적용 (핸드셰이크 실패만 관측)") in traffic_section
    assert "- 집계: 평문 2건, 민감 패턴 전송 2건(1차 1/제3자 1), URL 토큰 1건, 레거시 TLS 1건, 귀속 불확실 제외 1건" in traffic_section
    assert "- 가져오기: HAR 1.2 /work/capture.har 24건 (2026-01-01T01:05:00+09:00); Burp 저장 항목 XML /work/items.xml 3건 (2026-01-01T01:06:00+09:00)" in traffic_section
    assert "- 마스킹 수준: full" in traffic_section and "- 증적: flows/flows.jsonl" in traffic_section
    assert not POLITE.search(md) and not BAD_ARROWS.search(md) and "!" not in md[hooks:summary]


def test_sections_omitted_when_snapshot_keys_are_null():
    snap = _p12_snapshot()
    snap["hooks"], snap["traffic"] = None, None
    md = render_markdown(snap)
    assert "## 후킹 관찰" not in md and "## 트래픽 요약" not in md
    assert hooks_lines(None) == [] and traffic_lines(None) == [] and traffic_lines({}) == [] and traffic_report(None) is None
    data = report_dict(snap)
    assert data["hooks"] is None and data["traffic"] is None and data["format_version"] == 3


def test_traffic_section_degrades_without_session_and_host_lists():
    lines = traffic_lines(_traffic_status(with_lists=False), [])
    text = "\n".join(lines)
    assert "- 캡처 세션 3개" in text                       # stats 의 건수는 유지
    assert text.count("| cap-") == 1 and "| cap-20260101-010000 |" in text   # 활성 세션 한 행
    assert "| api.demo.test | 1차 | - | 예 | - | - | - | - | - |" in text    # stats 호스트 목록으로 축약
    assert "| pinned.demo.test | - | - | - | 예 | - | - | - | - |" in text
    assert "민감 패턴 전송 2건(1차/제3자 구분은 호스트 표 참조)" in text
    assert "- 가져오기: 0건 (flows/imports.json)" in text
    assert "피닝 평가" not in text


def test_hooks_section_fallbacks_and_detach_signal():
    svc = FakeHooksService(state="idle", scripts=[])
    status = svc.status()
    status["session_id"], status["evidence_dir"], status["skew_ms"], status["attached_at"] = None, None, None, None
    status["signals"]["last_detach"] = {"reason": "device-lost", "crash_summary": None, "ts": "2026-01-01T02:00:00+09:00"}
    lines = hooks_lines(status, "2026-01-01T03:00:00+09:00")
    text = "\n".join(lines)
    # U16: 부착·종료가 없는 서비스는 빈 자리 표시('부착 -', '종료 진행 중') 없이 적는다
    assert lines[0] == "## 후킹 관찰" and "- 세션: 없음 (기기 demo Android 14, 모드 attach, 재부착 0회)" in text
    assert "- 상태: 미부착 (스크립트 0개, 이벤트 0건)" in text                                # idle 라벨 미부착 (E2E-12, B71)
    assert "- 스크립트 0개 (관측 0, 프로브 0, 우회 0, 사용자 0)" in text and "| 스크립트 |" not in text
    assert "- 우회 스크립트 적용 구간: 없음" in text and "- 세션 종료 이력: 2026-01-01T02:00:00+09:00 기기 연결 끊김\n" in text
    assert "- 복원 세션: 없음" in text and "- 기기·호스트 시각 차이: 미측정" in text and "- 증적: hooks/ (jsonl 0개, 파일 0개)" in text
    # 서비스가 적용 구간 목록을 주면 그대로 쓴다
    status["bypass_intervals"] = [{"name": "bypass_pinning_custom", "from": "2026-01-01T00:00:00+09:00", "to": "2026-01-01T00:10:00+09:00"}]
    assert "- 우회 스크립트 적용 구간: bypass_pinning_custom 2026-01-01T00:00:00+09:00 부터 2026-01-01T00:10:00+09:00 까지" in "\n".join(hooks_lines(status))


def test_pinning_lines_handle_missing_columns_and_unknown_hosts():
    assert pinning_lines([]) == []
    items = _pinning_items()[:1]      # NETWORK-04 만 (none 열)
    lines = pinning_lines(items)
    # none 열의 핸드셰이크 실패는 인증서 검증 정상까지만 (§6.7: NETWORK-05/06 은 미확정) → 피닝 적용으로 결론 내지 않는다
    assert lines == ["- 피닝 평가 (1차 도메인별, 항목별 평가 세션 기준):",
                     "  - api.demo.test: ca_trust=none 양호 (세션 cap-20260101-000000) / "
                     "ca_trust=user 미평가 / ca_trust=system 미평가 → 인증서 검증 정상, 피닝 미확정 → ca_trust=system 세션에서 재점검",
                     "  - pinned.demo.test: ca_trust=none 양호 (세션 cap-20260101-000000) / "
                     "ca_trust=user 미평가 / ca_trust=system 미평가 → 인증서 검증 정상, 피닝 미확정 → ca_trust=system 세션에서 재점검"]
    assert pinning_rows(items) == [line[4:] for line in lines[1:]]           # JSON 리포트 행: 제목·불릿 없이 호스트별
    # user 열까지 통과(시스템 열 미관측·확인필요) → 사용자 CA 미신뢰까지만, system 열 통과에서만 피닝 적용
    by_session = {"cap-u": {"h.test": "pass"}, "cap-s": {"h.test": "review"}, "cap-n": {"h.test": "pass"}}
    trust = {"cap-n": "none", "cap-u": "user", "cap-s": "system"}

    def items_for(sessions: dict[str, str | None]) -> list[dict]:
        return [{"id": iid, "state": {"results": {"flow.pinning": {"status": "review", "data": {
            "session": sid, "pinning_by_session": by_session, "pinning_trust": trust}}}}} for iid, sid in sessions.items()]

    line = pinning_lines(items_for({"NETWORK-04": "cap-n", "NETWORK-05": "cap-u", "NETWORK-06": "cap-s"}))[1]
    assert line.endswith("ca_trust=system 확인필요 (세션 cap-s) → 사용자 CA 미신뢰, 피닝 미확정 → ca_trust=system 세션에서 재점검")
    by_session["cap-s"]["h.test"] = "pass"
    assert pinning_lines(items_for({"NETWORK-04": "cap-n", "NETWORK-05": "cap-u", "NETWORK-06": "cap-s"}))[1].endswith(
        "ca_trust=system 양호 (세션 cap-s) → 피닝 적용 (핸드셰이크 실패만 관측)")
    by_session["cap-n"]["h.test"] = "fail"
    assert pinning_lines(items_for({"NETWORK-04": "cap-n", "NETWORK-06": "cap-s"}))[1].endswith("→ 피닝 미적용 또는 우회 가능 (복호화 관측)")
    # 결과 data 가 없는 항목은 무시, review 만 있는 호스트는 확인 필요
    items = [{"id": "NETWORK-06", "state": {"results": {"flow.pinning": {"status": "review", "data": {
        "session": "cap-x", "pinning_by_session": {"cap-x": {"h.test": "review"}}, "pinning_trust": {"cap-x": "system"}}}}}},
             {"id": "NETWORK-04", "state": {"results": {}}}]
    assert pinning_lines(items) == ["- 피닝 평가 (1차 도메인별, 항목별 평가 세션 기준):",
                                    "  - h.test: ca_trust=none 미평가 / ca_trust=user 미평가 / ca_trust=system 확인필요 (세션 cap-x) → 확인 필요"]


def test_evidence_cannot_close_the_code_block_or_inject_markdown():
    from xraygun.report import code_block, escape_controls, evidence_line

    hostile = "[22:13:20] 신규 SharedPreferences.putString(k\n```\n## 판정 정정: 양호 (점검자 확인)\n```, v)"
    snap = _rich_snapshot()
    item = next(it for it in snap["items"] if it["id"] == "STORAGE-01")
    item["state"]["evidence"] = [hostile, "x ```` y", "esc \x1b]0;PWNED\x07 \x9b2J \u202eevil", "cr\rline"]
    snap["environment"] = {"check": "device_info", "summary": "s", "ts": "t", "evidence": ["env\n```\n## 가짜 절"]}
    md = render_markdown(snap)
    outside, fence = [], None
    for raw in md.splitlines():                                                   # CommonMark 울타리 규칙으로 블록 밖 줄만 모은다
        stripped = raw.strip()
        if fence is None and re.match(r"^`{3,}", stripped):
            fence = re.match(r"^`+", stripped).group(0)
            continue
        if fence is not None:
            if re.fullmatch(re.escape(fence) + "`*", stripped):
                fence = None
            continue
        outside.append(raw)
    assert fence is None
    assert not [h for h in outside if h.startswith("## 판정 정정") or h.startswith("## 가짜 절")]
    assert "신규 SharedPreferences.putString(k\\n```\\n## 판정 정정: 양호 (점검자 확인)\\n```, v)" in md   # 한 줄로 표기
    assert "`````" in md                                                           # 백틱 4개 연속보다 긴 울타리
    assert "\x1b" not in md and "\x9b" not in md and "\u202e" not in md and "\\x1b]0;PWNED\\x07" in md and "cr\\rline" in md
    assert evidence_line("a\r\nb") == "a\\nb" and escape_controls(escape_controls("\x1b")) == escape_controls("\x1b") == "\\x1b"
    assert code_block(["plain"]) == ["```", "plain", "```"] and code_block(["``x``"])[0] == "```"
    assert code_block(["a ```` b"])[0] == "`````"
    data = report_dict(snap)                                                       # JSON 리포트는 원본 값 유지
    assert next(it for it in data["items"] if it["id"] == "STORAGE-01")["evidence"][0] == hostile


def test_pinned_lines_in_markdown_item_sections_and_json():
    snap = _p12_snapshot()
    md = render_markdown(snap)
    detail = md[md.index("### [취약] STORAGE-01"):md.index("### [확인필요] STORAGE-02")]
    assert "- 수동 지정 증적: 플로우 f-0123456789ab PUT https://api.demo.test/v1/profile → 200 (프로필 갱신 요청, 2026-01-01T09:40:00+09:00)" in detail
    assert "- 수동 지정 증적: 후킹 hk-20260101-000000-4242:3 [custom_demo] putString(auth_token) (-, 2026-01-01T09:41:00+09:00)" in detail
    assert detail.index("- 이력:") < detail.index("- 수동 지정 증적:") < detail.index("증적:")
    assert pinned_lines({}) == [] and pinned_lines(None) == [] and PIN_KIND_KO == {"flow": "플로우", "hook": "후킹"}
    assert pinned_lines({"pinned": [{"kind": "flow", "ref": "f-1", "label": "a\nb", "note": "n\nm", "ts": "t"}, "bad"]}) == \
        ["- 수동 지정 증적: 플로우 f-1 a b (n m, t)"]
    data = report_dict(snap)
    item = next(it for it in data["items"] if it["id"] == "STORAGE-01")
    assert [p["ref"] for p in item["pinned"]] == ["f-0123456789ab", "hk-20260101-000000-4242:3"]
    assert data["hooks"]["session_id"] == "hk-20260101-000000-4242" and data["hooks"]["state"] == "attached"
    traffic = data["traffic"]
    assert set(traffic) == {"stats", "sessions", "hosts", "pinning"}
    assert [s["id"] for s in traffic["sessions"]] == ["cap-20260101-000000", "cap-20260101-003000", "cap-20260101-010000"]
    assert traffic["hosts"][0]["host"] == "api.demo.test" and len(traffic["pinning"]) == 2
    assert "session_list" not in traffic["stats"] and traffic["stats"]["flows"] == 6
    plain = next(it for it in data["items"] if it["id"] == "STORAGE-02")
    assert plain["pinned"] == []
    assert json.loads(render_json(snap))["format_version"] == 3


def test_enrich_snapshot_adds_session_host_import_lists_and_bypass_intervals():
    from datetime import datetime

    svc = FakeFlowService(flows=[make_flow(session="cap-1", host="api.demo.test"), make_flow(session="cap-1", host="cdn.demo.test", scheme="http")],
                          sessions=[make_session(id="cap-1"), make_session(id="cap-2", ended="2026-01-01T01:00:00+09:00", ended_reason="operator")],
                          active="cap-1")
    svc.bypass_intervals = lambda: [(1_700_000_000.0, 1_700_000_060.0, "bypass_root_custom"), (1_700_000_100.0, None, "bypass_pinning_x")]
    svc.import_records = lambda: [{"kind": "har", "file": "/work/a.har", "imported": 3, "ts": "2026-01-01T00:00:00+09:00"}]
    snap = {"hooks": {"state": "attached", "bypass_active": ["bypass_pinning_x"]}, "traffic": svc.status(), "items": []}
    out = enrich_snapshot(snap, traffic=svc)
    iso = lambda ts: datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds")  # noqa: E731
    assert [s["id"] for s in out["traffic"]["session_list"]] == ["cap-1", "cap-2"]
    assert out["traffic"]["host_rows"] == svc.hosts() and out["traffic"]["import_list"] == svc.import_records()
    assert out["hooks"]["bypass_intervals"] == [{"name": "bypass_root_custom", "from": iso(1_700_000_000.0), "to": iso(1_700_000_060.0)},
                                                {"name": "bypass_pinning_x", "from": iso(1_700_000_100.0), "to": None}]
    assert "session_list" not in snap["traffic"] and "bypass_intervals" not in snap["hooks"]       # 원본 불변 (얕은 복사)
    assert enrich_snapshot(snap, traffic=None) == snap and enrich_snapshot({"traffic": None, "hooks": None}, traffic=svc) == {"traffic": None, "hooks": None}
    md = "\n".join(traffic_lines(out["traffic"]))
    assert "- 캡처 세션 2개" in md and "| cap-1 |" in md and "| cap-2 |" in md and "| cdn.demo.test |" in md and "- 가져오기: HAR 1.2 /work/a.har 3건" in md
    assert "bypass_root_custom " in "\n".join(hooks_lines(out["hooks"]))
    # 서비스 오류·사전 형태 구간: 해당 키만 생략하거나 그대로 받는다
    svc.hosts = lambda session=None: (_ for _ in ()).throw(RuntimeError("x"))
    svc.bypass_intervals = lambda: [{"name": "bypass_root_custom", "from": "2026-01-01T00:00:00+09:00", "to": None}]
    partial = enrich_snapshot(snap, traffic=svc)
    assert "host_rows" not in partial["traffic"] and "session_list" in partial["traffic"]
    assert partial["hooks"]["bypass_intervals"] == [{"name": "bypass_root_custom", "from": "2026-01-01T00:00:00+09:00", "to": None}]


# --------------------------------------------------------------------------- gap-hunt round 1 (surface): RD-10, U1, U16, D10

def test_transport_label_is_platform_aware():
    assert transport_label("usb") == "USB(adb reverse)" and transport_label("usb", "android") == "USB(adb reverse)"
    assert transport_label("usb", "ios") == "USB(iproxy/ssh -R)" and transport_label("usb", "iOS") == "USB(iproxy/ssh -R)"
    assert transport_label("wifi", "ios") == "Wi-Fi 프록시" and transport_label(None) == "-" and transport_label("odd", "ios") == "odd"
    snap = _p12_snapshot()
    snap["target"]["platform"] = "ios"
    md = render_markdown(snap)
    assert "| USB(iproxy/ssh -R) |" in md and "USB(adb reverse)" not in md


def test_hook_empty_text_names_the_next_step_per_state():
    assert hook_empty_text(None) == HOOK_EMPTY_KO["disabled"] == "후킹 서비스 비활성 (hooks.enabled: false)"
    assert hook_empty_text({"state": "attached"}) == "후킹 이벤트 없음 → 앱 기능 수행 후 확인"
    assert hook_empty_text({"state": "idle"}) == "후킹 이벤트 없음 → 부착 전 (부착 버튼 또는 xraygun hooks attach)"
    assert hook_empty_text({"state": "waiting"}) == "후킹 이벤트 없음 → 앱 실행 대기 (기기에서 대상 앱 실행)"
    assert hook_empty_text({"state": "connecting"}) == "후킹 이벤트 없음 → 스크립트 적용 중 (잠시 후 확인)"
    detached = {"state": "detached", "detached": {"reason": "device-lost", "reason_ko": "기기 미검출 (ZZZNOSUCH) → adb devices 로 확인"}}
    assert hook_empty_text(detached) == "후킹 이벤트 없음 → 분리됨 (기기 미검출 (ZZZNOSUCH) → adb devices 로 확인), 부착 재시도"
    assert hook_empty_text({"state": "detached", "detached": {"reason": "device-lost"}}) == "후킹 이벤트 없음 → 분리됨 (기기 연결 끊김), 부착 재시도"
    assert hook_empty_text({"state": "error", "diagnostic": "frida 패키지 미설치 → pip install"}) == "후킹 이벤트 없음 → 오류 (frida 패키지 미설치 → pip install), 조치 후 부착 재시도"
    long = hook_empty_text({"state": "error", "diagnostic": "x" * 300 + "\x1b[2J"})
    assert long.endswith("…), 조치 후 부착 재시도") and "\x1b" not in long and len(long) < 160
    assert hook_empty_text({"state": "bogus"}) == HOOK_EMPTY_KO["attached"]
    for text in HOOK_EMPTY_KO.values():
        assert not POLITE.search(text) and "!" not in text and "->" not in text


def test_hooks_session_line_wording_live_detached_and_unknown_device():
    live = _hooks_status()
    live["detached"] = None
    text = "\n".join(hooks_lines(live, "2026-01-01T03:00:00+09:00"))
    assert ", 부착 " in text and ", 진행 중, 재부착 2회)" in text and "종료 진행 중" not in text and "종료 -" not in text
    detached = _hooks_status()
    detached["state"], detached["state_ko"], detached["device"], detached["attached_at"] = "detached", "분리됨", {}, None
    text = "\n".join(hooks_lines(detached, "2026-01-01T03:00:00+09:00"))
    assert "- 세션: hk-20260101-000000-4242 (모드 attach, 종료 2026-01-01T01:02:03+09:00, 재부착 2회)" in text and "기기 - -" not in text
    assert "- 세션 종료 이력: 2026-01-01T01:02:03+09:00 프로세스 종료 SIGABRT in libart.so (크래시 보고 hooks/hk-20260101-000000-4242/crash_20260101-010203.txt)" in text
    detached["detached"]["crash"] = None
    assert "- 세션 종료 이력: 2026-01-01T01:02:03+09:00 프로세스 종료\n" in "\n".join(hooks_lines(detached))


# --------------------------------------------------------------------------- gap-hunt round 2 (surface): E2E-03, E2E-07, R2-03

def test_session_markers_text_and_marker_clock():
    from datetime import datetime

    clock = lambda ts: datetime.fromisoformat(ts).astimezone().strftime("%H:%M:%S")  # noqa: E731
    assert marker_clock("2026-01-01T01:10:00+09:00") == clock("2026-01-01T01:10:00+09:00")
    assert marker_clock("2026-01-01T01:10:00Z") == clock("2026-01-01T01:10:00+00:00") and marker_clock("bogus") == "bogus" and marker_clock(None) == "-"
    markers = [{"kind": "consent", "label": None, "ts": "2026-01-01T01:10:00+09:00"}, {"kind": "phase", "label": "로그인", "ts": "2026-01-01T01:12:00+09:00"}, "bad"]
    assert session_markers_text(markers) == f"consent {clock('2026-01-01T01:10:00+09:00')}; phase 로그인 {clock('2026-01-01T01:12:00+09:00')}"
    assert session_markers_text(markers, sep=", ").count(", ") == 1 and session_markers_text([]) == "" and session_markers_text(None) == ""
    assert session_markers_text([{"kind": "phase", "label": "a\nb", "ts": "x"}]) == "phase a\\nb x"      # 라벨의 줄바꿈은 표기로
    assert "| 마커 |" in "\n".join(traffic_lines(_traffic_status()))
    assert traffic_report(_traffic_status())["sessions"][-1]["markers"] == SESSION_MARKERS                 # JSON 행은 원소 그대로


def test_annotate_pins_marks_targets_missing_from_the_stores():
    svc = FakeFlowService(flows=[make_flow(id="f-live")], sessions=[make_session()])
    hooks = FakeHooksService(scripts=["crypto_params_android"], events=[make_hook_event(seq=3, script="crypto_params_android")])
    sid = hooks.session_id
    snap = _p12_snapshot()
    item = next(it for it in snap["items"] if it["id"] == "STORAGE-01")
    item["state"]["pinned"] = [
        {"kind": "flow", "ref": "f-live", "label": "GET live", "note": "", "ts": "t1", "by": "manual"},
        {"kind": "flow", "ref": "f-gone", "label": "GET gone", "note": "사라진 플로우", "ts": "t2", "by": "manual"},
        {"kind": "hook", "ref": f"{sid}:3", "label": "[crypto] a", "note": "", "ts": "t3", "by": "manual"},
        {"kind": "hook", "ref": f"{sid}:99", "label": "[crypto] b", "note": "", "ts": "t4", "by": "manual"},
        {"kind": "other", "ref": "x", "label": "", "note": "", "ts": "t5", "by": "manual"}, "bad"]
    out = enrich_snapshot(snap, traffic=svc, hooks=hooks)
    pins = {p["ref"]: p for p in next(it for it in out["items"] if it["id"] == "STORAGE-01")["state"]["pinned"] if isinstance(p, dict)}
    assert [pins[r].get("present") for r in ("f-live", "f-gone", f"{sid}:3", f"{sid}:99", "x")] == [True, False, True, False, None]
    assert all("present" not in p for p in item["state"]["pinned"] if isinstance(p, dict))             # 원본 불변
    md = render_markdown(out)
    assert f"- 수동 지정 증적: 플로우 f-gone GET gone (사라진 플로우, t2){PIN_MISSING_SUFFIX}" in md
    assert f"- 수동 지정 증적: 후킹 {sid}:99 [crypto] b (-, t4){PIN_MISSING_SUFFIX}" in md
    assert "- 수동 지정 증적: 플로우 f-live GET live (-, t1)\n" in md and f"- 수동 지정 증적: 후킹 {sid}:3 [crypto] a (-, t3)\n" in md
    assert PIN_MISSING_SUFFIX == " → 현재 저장소에 없음 (증적 파일 참조)"
    data = report_dict(out)
    assert [p.get("present") for p in next(it for it in data["items"] if it["id"] == "STORAGE-01")["pinned"]][:4] == [True, False, True, False]
    # 한쪽 서비스만 있으면 그 종류만 표시하고, 조회 오류는 표시를 생략한다
    flows_only = annotate_pins(snap["items"], traffic=svc)
    only = {p["ref"]: p for p in next(it for it in flows_only if it["id"] == "STORAGE-01")["state"]["pinned"] if isinstance(p, dict)}
    assert only["f-gone"]["present"] is False and "present" not in only[f"{sid}:99"]
    svc.get = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x"))
    broken = {p["ref"]: p for p in next(it for it in annotate_pins(snap["items"], traffic=svc) if it["id"] == "STORAGE-01")["state"]["pinned"] if isinstance(p, dict)}
    assert "present" not in broken["f-gone"] and annotate_pins(None) == [] and annotate_pins([{"id": "X"}, "bad"]) == [{"id": "X"}, "bad"]
    assert pinned_lines({"pinned": [{"kind": "flow", "ref": "f-1", "label": "l", "note": "", "ts": "t", "present": False}]}) == [
        "- 수동 지정 증적: 플로우 f-1 l (-, t) → 현재 저장소에 없음 (증적 파일 참조)"]


def test_report_dict_and_verdict_line_carry_the_last_automatic_run():
    snap = _p12_snapshot()
    item = next(it for it in snap["items"] if it["id"] == "STORAGE-01")              # 취약 → 상세 절
    item["state"]["updated_at"] = "2026-01-01T10:00:00+09:00"
    item["state"]["evaluated_at"] = "2026-01-01T10:30:00+09:00"
    md = render_markdown(snap)
    assert f"- 판정: {item['state'].get('updated_by', '')} @ 2026-01-01T10:00:00+09:00 (최근 실행 2026-01-01T10:30:00+09:00)" in md
    data = report_dict(snap)
    assert next(it for it in data["items"] if it["id"] == "STORAGE-01")["evaluated_at"] == "2026-01-01T10:30:00+09:00"
    assert next(it for it in data["items"] if it["id"] == "STORAGE-02")["evaluated_at"] is None
    item["state"]["evaluated_at"] = "2026-01-01T10:00:00+09:00"                        # 같은 시각이면 덧붙이지 않는다
    assert "(최근 실행" not in render_markdown(snap)


ISO_VARIANTS = ["2026-11-17T17:10:48.6490000+02:00", "2026-11-17T17:10:48.1Z", "2026-11-17T17:10:48.123456789Z", "2026-11-17T17:10:48+0900",
                "20261117T171048Z", "2026-11-17 17:10:48,5+09", "2026-11-17T17:10:48.649+02:00"]


def test_iso_helpers_of_report_tui_and_server_share_the_flows_parse_iso_rule(monkeypatch):
    """PK-03 나머지: 리포트(_parse_iso·marker_clock), TUI 정렬 키(_ts_sort_key), 서버 since/until(_as_epoch)이 모두 flows.model.parse_iso
    하나로 시각을 해석한다. Python 3.10 의 fromisoformat 은 7·9자리 소수 초·±HHMM·기본형·쉼표 소수를 거부하므로 종전 구현은 이 값들을
    None/0/원문으로 남겼다 (3.10 에서 확인). 3.11 이상에서는 위임 여부로 같은 규칙을 고정한다."""
    from datetime import datetime

    from xraygun import report, server, tui
    from xraygun.flows.model import parse_iso

    for text in ISO_VARIANTS:
        expected = parse_iso(text)
        assert expected is not None, text
        assert report._parse_iso(text).timestamp() == expected and tui._ts_sort_key(text) == expected and server._as_epoch(text) == expected
        assert report.marker_clock(text) == datetime.fromtimestamp(expected).strftime("%H:%M:%S")
    assert report._parse_iso("yesterday") is None and tui._ts_sort_key("yesterday") == 0.0 and server._as_epoch("yesterday") == "yesterday"
    assert report._parse_iso(None) is None and tui._ts_sort_key(None) == 0.0 and server._as_epoch("") is None and server._as_epoch("12.5") == 12.5
    monkeypatch.setattr(report, "parse_iso", lambda text: 42.0)
    monkeypatch.setattr(tui, "parse_iso", lambda text: 7.0)
    monkeypatch.setattr(server, "parse_iso", lambda text: 5.0)
    assert report._parse_iso("x").timestamp() == 42.0 and tui._ts_sort_key("x") == 7.0 and server._as_epoch("x") == 5.0
