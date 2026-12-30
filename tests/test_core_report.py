"""보고서 시험: 받는 사람이 읽는 순서(요약, 취약점 설명과 근거, 확인할 항목, 부록), 절 선택, 앱이 만든 값이 문서 구조를 바꾸지 못함, JSON 필드."""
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
from xraygun.models import RAW_VALUES_WARNING, Status, Target
from xraygun.report import enrich_snapshot, render_json, render_markdown

FIXTURE = ROOT / "tests" / "fixtures" / "cli_checklist.yaml"


RECORDS = "## 항목별 판정 기록과 증적 원문"          # 부록: 취약·확인필요·오류 항목의 판정 기록과 증적


def record(md: str, start: str, end: str | None = None) -> str:
    """부록에서 항목 하나의 기록."""
    part = md[md.index(RECORDS):]
    return part[part.index(start):part.index(end) if end else None]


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
    detail = md[md.index(RECORDS):]
    assert "- 비고:\n  > 1행 | 파이프  \n  > 2행: \\`\\`\\`  \n  >\n  > 3행\n" in detail
    assert "\n2행: ```\n" not in detail                          # 목록 밖으로 새는 원문 줄 없음
    assert "- 자동 점검 요약: [source.grep] 하드코딩된 시크릿 추정 문자열 발견 (2건) → 자격증명 노출" in detail
    assert "- 수동 판정 고정: 자동 점검 결과가 판정을 덮어쓰지 않음" in detail
    # 자동 요약과 비고가 같으면 한 번만 표시
    review_block = record(md, "### [확인필요] STORAGE-02", "### [오류] RESILIENCE-01")
    assert review_block.count("[adb.x] 확인 필요 → 수동") == 1 and "자동 점검 요약" not in review_block
    # 표 셀은 한 줄로 접힘
    table_row = next(l for l in md.splitlines() if l.startswith("| STORAGE-01 |"))
    assert "1행 \\| 파이프 2행: \\`\\`\\`  3행 |" in table_row and "\n" not in table_row
    # 점검자의 의견은 취약점 절에도 줄을 나눈 채 실린다
    assert "**점검자 의견**\n\n> 1행 | 파이프  \n> 2행: \\`\\`\\`  \n>\n> 3행\n" in md[:md.index(RECORDS)]


def test_error_and_unchecked_items_are_listed_as_not_checked():
    """점검이 끝나지 않은 항목은 '점검하지 못한 항목' 표에서 이유와 함께 알리고, 증적은 부록에 남긴다."""
    md = render_markdown(snapshot_with_states())
    missed = md[md.index("### 점검하지 못한 항목"):md.index("## 양호·해당없음 항목")]
    assert "양호로 보면 안 됨" in missed and "| RESILIENCE-01 | 중 | 오류 | 점검 실행 오류: adb 미설치 |" in missed
    assert "| PRIVACY-01 | " in missed and " | 미점검 | 점검 결과 없음 | " in missed
    section = record(md, "### [오류] RESILIENCE-01")
    assert "- 비고: 점검 실행 오류: adb 미설치" in section
    assert "AdbError: adb 명령 없음" in section
    assert "⚠" not in md and not re.search(r"(합니다|습니다|세요)", md)


def test_json_report_exposes_note_fields():
    data = json.loads(render_json(snapshot_with_states()))
    item = next(it for it in data["items"] if it["id"] == "STORAGE-01")
    assert item["note_manual"] is True and item["auto_summary"].startswith("[source.grep]") and item["locked"] is True
    err = next(it for it in data["items"] if it["id"] == "RESILIENCE-01")
    assert err["status"] == "error" and err["note_manual"] is False


def test_report_without_fail_or_error_items_says_so():
    engine = Engine(load_checklist(str(FIXTURE)), Target(platform="android", package="com.example.demoapp", device="demo"),
                    run_on_start=False)
    engine._apply_platform_na()
    md = render_markdown(engine.snapshot())
    assert "## 취약점\n\n취약으로 판정한 항목 없음.\n" in md and "### 먼저 고칠 취약점" not in md and RECORDS not in md
    assert "취약 0건, 확인필요 0건, 양호 0건, 미점검 7건." in md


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
    detail = record(md, "### [취약] STORAGE-01", "### [확인필요] STORAGE-02")
    assert EVIDENCE_LINE_LIMIT == 120
    assert "[source.grep] 줄 119" in detail and "[source.grep] 줄 120" not in detail
    assert "```\n(외 30줄, JSON 보고서 참조)\n" in detail
    error_block = record(md, "### [오류] RESILIENCE-01")
    assert "오류 줄 119" in error_block and "오류 줄 120" not in error_block and "(외 10줄, JSON 보고서 참조)" in error_block
    short = render_markdown(_rich_snapshot(evidence_lines=100))
    assert "JSON 보고서 참조" not in record(short, "### [취약] STORAGE-01", "### [확인필요] STORAGE-02")
    data = json.loads(render_json(_rich_snapshot()))
    assert len(next(it for it in data["items"] if it["id"] == "STORAGE-01")["evidence"]) == 150     # JSON 은 전체


def test_row_labels_tell_support_and_earlier_results_apart():
    """점검 행 표기: 보조 근거 pass 는 '양호 (보조)', 다른 앱·이전 판정 기준의 행은 상태와 관계없이 사유를 붙인다."""
    snap = snapshot_with_states()
    items = {it["id"]: it for it in snap["items"]}
    items["STORAGE-01"]["state"]["results"] = {
        "source.grep": {"status": "pass", "data": {"support_only": True}},
        "adb.prefs_plaintext": {"status": "fail", "data": {"support_only": True}, "stale": "이전 빌드 결과"},
        "adb.sqlite_scan": {"status": "pass", "data": {"support_only": True}, "stale": "이전 판정 기준 결과"},
        "adb.file_permissions": {"status": "pass", "stale": "이전 빌드 결과"},
        "hook.observe": {"status": "skip"},
        "flow.hosts": {"status": "pass"},
    }
    items["RESILIENCE-01"]["state"]["results"] = {"adb.root": {"status": "error", "stale": "다른 앱 결과"}}
    items["STORAGE-03"]["state"].update(status="pass", results={"adb.file_permissions": {"status": "pass", "stale": "이전 빌드 결과"}})
    md = render_markdown(snap)
    fail = md[md.index("### [취약] STORAGE-01"):md.index("### [확인필요] STORAGE-02")]
    assert ("- 점검 행: [source.grep] 양호 (보조) / [adb.prefs_plaintext] 취약 (이전 빌드 결과) / [adb.sqlite_scan] 양호 (보조, 이전 판정 기준 결과) / "
            "[adb.file_permissions] 양호 (이전 빌드 결과) / [hook.observe] 미수행 / [flow.hosts] 양호\n") in fail
    assert "- 점검 행: [adb.root] 오류 (다른 앱 결과)\n" in md[md.index("### [오류] RESILIENCE-01"):]
    assert "> 현재 앱·판정 기준의 것이 아닌 결과가 남은 항목 3건 → 재점검 후 확정: " in md
    noted = next(line for line in md.splitlines() if line.startswith("> 현재 앱·판정 기준의"))
    assert all(iid in noted for iid in ("STORAGE-01", "STORAGE-03", "RESILIENCE-01"))
    rows = next(it for it in report_dict(snap)["items"] if it["id"] == "STORAGE-01")["results"]
    assert rows["adb.sqlite_scan"]["stale"] == "이전 판정 기준 결과"
    plain = render_markdown(snapshot_with_states())                                  # 대조: 이전 결과·점검 행이 없으면 아무 줄도 늘지 않는다
    assert "점검 행" not in plain and "현재 앱·판정 기준의" not in plain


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
    assert head.startswith("# 모바일 앱 취약점 점검 보고서\n") and "- 대상: Android / com.example.demoapp (버전 1.4.2)" in head
    assert "- 기기: 연결 해제 (기기 미연결 또는 상태 비정상 (adb get-state: error: no devices), 2026-01-01T10:00:00+09:00 부터)" in head
    assert md.index("## 요약") < md.index("## 점검 환경")                                       # 환경은 결과 뒤의 부록
    env = md[md.index("## 점검 환경"):md.index("## 아티팩트")]
    assert "- 수집: [adb.device_info] 기기·앱 프로세스 정보 수집 완료 → 판정 없음 (2026-01-01T09:00:00+09:00)" in env
    assert "- 백엔드: adb -s 1A2B" in env and "ro.product.model=Pixel 7" in env and "앱 프로세스: 실행 중 (pid 1234)" in env
    art = md[md.index("## 아티팩트"):md.index(RECORDS)]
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
    assert "- 이력:" not in record(md, "### [확인필요] STORAGE-02", "### [오류] RESILIENCE-01")


def test_json_report_includes_environment_artifact_device_and_engine():
    snap = _rich_snapshot()
    data = report_dict(snap)
    assert data["format_version"] == REPORT_FORMAT_VERSION == 4
    assert data["device"] == snap["device"] and data["environment"] == snap["environment"] and data["artifact"] == snap["artifact"]
    assert data["engine"] == snap["engine"]
    item = next(it for it in data["items"] if it["id"] == "STORAGE-01")
    assert [h["kind"] for h in item["history"] if "kind" in h] == ["auto", "manual", "confirm", "note"]
    assert item["standards"]["maswe"][0]["url"].startswith("https://mas.owasp.org/MASWE/")
    assert json.loads(render_json(snap))["artifact"]["sha256"] == "ab" * 32


# ---------------------------------------------------------------------------- P12: 후킹 관찰·트래픽 요약·수동 지정 증적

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


def test_hook_and_traffic_sections_follow_the_results():
    md = render_markdown(_p12_snapshot())
    order = [md.index(f"\n## {title}\n") for title in ("요약", "취약점", "사람이 확인할 항목", "양호·해당없음 항목", "항목별 결과", "점검 환경", "아티팩트", "후킹 관찰",
                                                       "트래픽 요약", "항목별 판정 기록과 증적 원문")]
    assert order == sorted(order)                                    # 결과가 먼저, 점검 과정의 기록은 뒤
    hooks, traffic, end = order[-3:]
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
    traffic_section = md[traffic:end]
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
    assert "- 값 표시: 원문" in traffic_section and "- 증적: flows/flows.jsonl" in traffic_section
    assert f"> {RAW_VALUES_WARNING}" in md[:order[0]] and report_dict(_p12_snapshot())["warning"] == RAW_VALUES_WARNING
    assert not POLITE.search(md) and not BAD_ARROWS.search(md) and "!" not in md[hooks:end]


def test_sections_omitted_when_snapshot_keys_are_null():
    snap = _p12_snapshot()
    snap["hooks"], snap["traffic"] = None, None
    md = render_markdown(snap)
    assert "## 후킹 관찰" not in md and "## 트래픽 요약" not in md
    assert hooks_lines(None) == [] and traffic_lines(None) == [] and traffic_lines({}) == [] and traffic_report(None) is None
    data = report_dict(snap)
    assert data["hooks"] is None and data["traffic"] is None and data["manual"] is None and data["dumps"] is None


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
    detail = record(md, "### [취약] STORAGE-01", "### [확인필요] STORAGE-02")
    assert "**점검자가 고른 증적**\n\n- 플로우 f-0123456789ab PUT https://api.demo.test/v1/profile → 200 (프로필 갱신 요청, " in md[:md.index(RECORDS)]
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
    assert json.loads(render_json(snap))["format_version"] == REPORT_FORMAT_VERSION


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
    assert hook_empty_text({"state": "idle"}) == "후킹 이벤트 없음 → 부착 전 (연결 버튼 또는 xraygun hooks attach)"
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


def test_times_near_the_epoch_do_not_raise_on_windows():
    """실기기 회귀(Windows): 1970-01-02 이전의 지역 시각은 astimezone() 이 OSError 를 던져, 시각 하나가 잘못된 HAR 전체가 거부됐다."""
    from xraygun.flows.model import iso, parse_iso
    for text in ("1970-01-01T00:00:00", "1970-01-01", "0001-01-01T00:00:00"):
        value = parse_iso(text)
        assert value is None or isinstance(value, float), text
    assert parse_iso("1970-01-01T00:00:00Z") == 0.0
    assert parse_iso(iso(0.0)) == 0.0 and parse_iso(iso(86400.0)) == 86400.0


def test_iso_helpers_of_report_tui_and_server_share_the_flows_parse_iso_rule(monkeypatch):
    """PK-03 나머지: 리포트(_parse_iso·marker_clock), TUI 정렬 키(ts_sort_key), 서버 since/until(_as_epoch)이 모두 flows.model.parse_iso
    하나로 시각을 해석한다. Python 3.10 의 fromisoformat 은 7·9자리 소수 초·±HHMM·기본형·쉼표 소수를 거부하므로 종전 구현은 이 값들을
    None/0/원문으로 남겼다 (3.10 에서 확인). 3.11 이상에서는 위임 여부로 같은 규칙을 고정한다."""
    from datetime import datetime

    from xraygun import report, server
    from xraygun.flows.model import parse_iso
    from xraygun.tui import lines

    for text in ISO_VARIANTS:
        expected = parse_iso(text)
        assert expected is not None, text
        assert report._parse_iso(text).timestamp() == expected and lines.ts_sort_key(text) == expected and server._as_epoch(text) == expected
        assert report.marker_clock(text) == datetime.fromtimestamp(expected).strftime("%H:%M:%S")
    assert report._parse_iso("yesterday") is None and lines.ts_sort_key("yesterday") == 0.0 and server._as_epoch("yesterday") == "yesterday"
    assert report._parse_iso(None) is None and lines.ts_sort_key(None) == 0.0 and server._as_epoch("") is None and server._as_epoch("12.5") == 12.5
    monkeypatch.setattr(report, "parse_iso", lambda text: 42.0)
    monkeypatch.setattr(lines, "parse_iso", lambda text: 7.0)
    monkeypatch.setattr(server, "parse_iso", lambda text: 5.0)
    assert report._parse_iso("x").timestamp() == 42.0 and lines.ts_sort_key("x") == 7.0 and server._as_epoch("x") == 5.0


# ---------------------------------------------------------------------------- 결과 절: 요약, 취약점, 확인할 항목, 직접 확인한 저장소, 덤프, 절 선택

from markdown_it import MarkdownIt  # noqa: E402

from xraygun import findings, knowledge  # noqa: E402
from xraygun.report import FAIL_ROW_LIMIT, REVIEW_ROW_LIMIT, SECTIONS, VALUE_LIMIT, _code, _md_cell, _text, dump_lines, section_ids  # noqa: E402

AUTH = "shared_prefs/auth.xml"
PASSWORD = "P@ssw0rd!"


def checked(status: str, *evidence: str, **data) -> dict:
    return {"status": status, "summary": "", "evidence": list(evidence), "data": data}


def report_item(id: str, status: str, results: dict | None = None, *, title: str = "", severity: str = "high", **state) -> dict:
    """체크리스트 항목 하나의 스냅샷. 근거 표는 results 의 증적 줄에서 만들어진다."""
    results = results or {}
    evidence = [line for name, row in results.items() for line in [f"[{name}] {row['summary']}", *row["evidence"]]]
    return {"id": id, "group": id.split("-")[0], "title": title or f"{id} 점검", "severity": severity, "method": "hybrid", "platform": ["android"],
            "description": f"{id} 항목 설명", "masvs": "", "maswe": [], "mastg": [], "mtop10": [], "refs": [], "tags": [],
            "checks": [{"name": name, "params": {}} for name in results],
            "state": {"status": status, "note": "", "note_manual": False, "auto_summary": "", "evidence": evidence, "results": results, "locked": False, "history": [],
                      "pinned": [], "updated_at": "2026-01-01T10:00:00+09:00", "updated_by": "auto(startup)", "evaluated_at": None, **state}}


def report_snapshot(*items: dict, platform: str = "android") -> dict:
    counts = {s.value: sum(it["state"]["status"] == s.value for it in items) for s in Status}
    applicable, done = len(items) - counts["na"], counts["pass"] + counts["fail"]
    groups = [{"id": g, "title": f"{g} 분류"} for g in dict.fromkeys(it["group"] for it in items)]
    tally = {g["id"]: {s.value: sum(it["group"] == g["id"] and it["state"]["status"] == s.value for it in items) for s in Status} for g in groups}
    return {"project": "시험", "ts": "2026-01-01T12:00:00+09:00", "backend": "demo", "target": {"platform": platform, "package": "com.example.demoapp"},
            "checklist": {"name": "시험 체크리스트", "version": "1", "groups": groups}, "items": list(items),
            "summary": {"counts": counts, "total": len(items), "applicable": applicable, "done": done, "progress": done / applicable if applicable else 0.0,
                        "fail_high": sum(it["state"]["status"] == "fail" and it["severity"] == "high" for it in items),
                        "groups": [{**g, "applicable": sum(tally[g["id"]].values()) - tally[g["id"]]["na"], "done": tally[g["id"]]["pass"] + tally[g["id"]]["fail"],
                                    "fail": tally[g["id"]]["fail"], "review": tally[g["id"]]["review"], "counts": tally[g["id"]]} for g in groups]}}


def stored(*pairs: tuple[str, str], status: str = "fail", path: str = AUTH) -> dict:
    return {"adb.prefs_plaintext": checked(status, *(f"민감 키: {path}: {name} = {value}" for name, value in pairs))}


def section(md: str, start: str) -> str:
    """제목 하나의 내용: 같거나 높은 단계의 다음 제목 앞까지."""
    level = len(start) - len(start.lstrip("#"))
    begin = md.index(f"\n{start}") + 1
    following = re.search(rf"\n#{{1,{level}}} ", md[begin + 1:])
    return md[begin:begin + 1 + following.start()] if following else md[begin:]


def test_vulnerabilities_are_ordered_and_explained_with_their_evidence():
    known = knowledge.explain("STORAGE-01", "android")
    md = render_markdown(report_snapshot(
        report_item("CODE-02", "fail", {"manifest.target_sdk": checked("fail", "targetSdkVersion=28")}, severity="medium"),
        report_item("STORAGE-08", "fail", {"manifest.allow_backup": checked("fail", 'android:allowBackup="true"')}),
        report_item("STORAGE-01", "fail", stored(("user_pw", PASSWORD), ("note", "Bearer dGVzdC1kZW1vLWJlYXJlci10b2tlbi0wMDAx")), title="내부 저장소 평문 저장")))
    order = [line.split(" ")[2] for line in md.splitlines() if re.match(r"### \d+\. ", line)]
    assert order == ["STORAGE-01", "STORAGE-08", "CODE-02"]                     # 심각도, 노출된 값의 수 순서
    first = section(md, "## 요약")
    assert "점검 항목 3개 중 이 앱에 해당하는 3개의 결과: 취약 3건(심각도 상 2, 중 1), 확인필요 0건, 양호 0건." in first
    assert f"| 1 | STORAGE-01 | {known['title_fail']} | 상 | 2건: `{PASSWORD}` |" in first and re.search(r"\| 2 \| STORAGE-08 \| .+ \| 상 \| - \|", first)
    body = section(md, "### 1. STORAGE-01")
    assert body.startswith(f"### 1. STORAGE-01 {known['title_fail']} (심각도 상)\n\n점검 항목: 내부 저장소 평문 저장\n")
    marks = ["**무슨 취약점**: ", "**왜 취약한가**: ", "**이 앱에서 찾은 근거** (2건, 노출된 값 2건)", "| 위치 | 이름 | 값 |", "**악용 과정**\n\n1. ", "**예상 피해**: ",
             "**고치는 방법**\n\n- ", "고치기 전:\n\n```java\n", "고친 뒤:\n\n```java\n", "**재점검 방법**: ", "**심각도와 이유**: 상. ", "**표준**: "]
    places = [body.index(mark) for mark in marks]
    assert places == sorted(places)
    assert f"| `{AUTH}` | `user_pw` | **`{PASSWORD}`** |" in body                                  # 원문 그대로, 노출된 값은 굵게
    assert f"| `{AUTH}` | `note` | `Bearer `**`dGVzdC1kZW1vLWJlYXJlci10b2tlbi0wMDAx`** |" in body    # 값의 일부만 노출되면 그 부분만
    assert all(_text(step) in body for step in known["attack"] + known["fix"]) and known["code"]["good"] in body
    assert "[CWE-" in body and "https://cwe.mitre.org/data/definitions/" in body


def test_long_evidence_tables_and_values_say_how_much_is_left():
    many = report_item("STORAGE-01", "fail", stored(*((f"password_{i}", f"P@ssw0rd!{i}") for i in range(FAIL_ROW_LIMIT + 7))))
    snap = report_snapshot(many)
    body = section(render_markdown(snap), "### 1. STORAGE-01")
    assert body.count(f"| `{AUTH}` |") == FAIL_ROW_LIMIT
    assert f"(근거 {FAIL_ROW_LIMIT + 7}건 중 {FAIL_ROW_LIMIT}건 표시, 나머지는 '항목별 판정 기록과 증적 원문' 절 참조)" in body
    assert "나머지는 JSON 보고서 참조" in render_markdown(snap, "fail")          # 증적 절을 빼면 없는 절을 가리키지 않는다
    assert len(report_dict(snap)["items"][0]["findings"]) == FAIL_ROW_LIMIT + 7                     # JSON 은 전부

    long = "가나다 " * 200 + "password=Zx9TfQ2pL7mN4vB8 " + "라" * 100
    line = next(ln for ln in render_markdown(report_snapshot(report_item("STORAGE-01", "fail", stored(("memo", long))))).splitlines() if ln.startswith(f"| `{AUTH}`"))
    assert "**`Zx9TfQ2pL7mN4vB8`**" in line and f"(전체 {len(long):,}자)" in line and len(line) < VALUE_LIMIT + 200       # 뒤쪽에 있어도 노출된 부분은 보인다


def test_review_items_are_split_by_suspicion_and_say_what_to_check():
    suspect = report_item("AUTH-08", "review", stored(*((f"token_{i}", f"Zx9TfQ2pL7mN4vB8kQ{i}") for i in range(3)), status="review"))
    manual = report_item("CODE-12", "review", severity="medium", note="경로 검사 코드 없음\n서버 응답도 확인", note_manual=True)
    waiting = report_item("PRIVACY-13", "pending")
    md = render_markdown(report_snapshot(manual, suspect, waiting))
    assert "확인필요 2건 중 1건은 의심 근거가 있고, 1건은 의심 근거 없이 사람의 직접 확인만 남음." in md
    known = {i: knowledge.explain(i, "android") for i in ("AUTH-08", "CODE-12", "PRIVACY-13")}
    first = section(md, "### 의심 근거 있음 (1건)")
    assert f"#### AUTH-08 {known['AUTH-08']['title_review']} (심각도 상)" in first and "**`Zx9TfQ2pL7mN4vB8kQ0`**" in first
    assert f"**확인 방법**: {_text(known['AUTH-08']['retest'])}" in first and "CODE-12" not in first
    second = section(md, "### 직접 확인 필요 (1건)")
    assert f"| CODE-12 | 중 | {known['CODE-12']['title_review']} | {_text(known['CODE-12']['retest'])} |" in second
    assert "**점검자 의견**\n\n> 경로 검사 코드 없음  \n> 서버 응답도 확인\n" in second                  # 표로만 싣는 항목의 의견도 남는다
    missed = section(md, "### 점검하지 못한 항목 (1건)")
    assert f"| PRIVACY-13 | 상 | 미점검 | 점검 결과 없음 | {known['PRIVACY-13']['title_review']} |" in missed


def test_fail_item_keeps_unsettled_and_good_rows_apart():
    grep = {"source.grep": checked("fail", "[키 상수] com/demo/A.java:15: private static final String DES_KEY = \"12345678\";", counts={"키 상수": 1})}
    more = {"adb.sqlite_scan": checked("review", *(f"    CREATE TABLE t{i}: 민감 컬럼 pin_code (저장 값 없음)" for i in range(REVIEW_ROW_LIMIT + 2)))}
    good = {"manifest.exported": checked("pass", "외부 노출 컴포넌트 없음")}
    it = report_item("STORAGE-04", "fail", {**grep, **more, **good})
    rows = findings.rows(it, it["state"])
    body = section(render_markdown(report_snapshot(it)), "### 1. STORAGE-04")
    assert [sum(r["status"] == s for r in rows) for s in ("fail", "review", "pass")] == [1, REVIEW_ROW_LIMIT + 2, 1]
    assert "**이 앱에서 찾은 근거** (1건, 노출된 값 1건)" in body and f"**더 확인할 값과 동작** ({REVIEW_ROW_LIMIT + 2}건)" in body
    assert f"(근거 {REVIEW_ROW_LIMIT + 2}건 중 {REVIEW_ROW_LIMIT}건 표시, " in body and "(양호 쪽 근거 1건은 표에서 제외, " in body


def test_tester_verdict_without_tool_evidence_is_stated():
    it = report_item("PRIVACY-13", "fail", locked=True, updated_by="assessor", note="공개 설정을 꺼도 프로필 노출", note_manual=True)
    cleared = report_item("CODE-04", "pass", {"source.grep": checked("fail", "근거")}, locked=True, updated_by="assessor", note="정책상 허용", note_manual=True)
    md = render_markdown(report_snapshot(it, cleared))
    # 점검자가 도구와 다르게 정한 항목은 양호 표에 있어도 도구의 결과를 함께 알린다
    assert "**점검자가 정한 판정**: 양호 (assessor, 2026-01-01T10:00:00+09:00)\n\n**자동 점검의 결과**: [source.grep] 취약\n" in section(md, "## 양호·해당없음 항목")
    body = section(md, "### 1. PRIVACY-13")
    assert "**점검자가 정한 판정**: 취약 (assessor, 2026-01-01T10:00:00+09:00)" in body and "**자동 점검의 결과**" not in body and "> 공개 설정을 꺼도 프로필 노출\n" in body
    assert "표에 실을 근거 없음." in body and "| 위치 |" not in body


def test_item_without_knowledge_uses_the_checklist_text():
    """직접 만든 체크리스트의 항목은 설명이 없으므로 체크리스트의 제목과 설명만 싣고 빈 제목을 남기지 않는다."""
    it = report_item("CUSTOM-01", "fail", {"custom.plugin": checked("fail", "나눌 수 없는 줄 그대로")}, title="사내 규정 위반", refs=["https://intra.example/rule/7"])
    it["refs"] = ["https://intra.example/rule/7"]
    md = render_markdown(report_snapshot(it, report_item("CUSTOM-02", "review", title="사내 확인")))
    body = section(md, "### 1. CUSTOM-01")
    assert "### 1. CUSTOM-01 사내 규정 위반 (심각도 상)" in body and "**무슨 취약점**: CUSTOM-01 항목 설명" in body and "**심각도와 이유**: 상\n" in body
    assert not any(label in body for label in ("**왜 취약한가**", "**악용 과정**", "**고치는 방법**", "고치기 전", "**재점검 방법**"))
    assert "**표준**: https://intra.example/rule/7" in body and "| CUSTOM-02 | 상 | 사내 확인 | CUSTOM-02 항목 설명 |" in md
    assert report_dict(report_snapshot(it))["items"][0]["explain"] is None


def test_pass_and_na_items_are_compact_tables():
    passed = report_item("CODE-10", "pass", title="동적 코드 로딩", note="[source.grep] 패턴 없음 | 미수행")
    passed["state"]["pinned"] = [{"kind": "flow", "ref": "f-1", "label": "GET /", "note": "", "ts": "t"}]
    md = render_markdown(report_snapshot(passed, report_item("NETWORK-02", "na", title="iOS ATS", note="대상 플랫폼(android)에 해당 없음")))
    part = section(md, "## 양호·해당없음 항목")
    assert "### 양호 (1건)" in part and "| CODE-10 | 동적 코드 로딩 | 상 | [source.grep] 패턴 없음 \\| 미수행 |" in part
    assert "### 해당없음 (1건)" in part and "| NETWORK-02 | iOS ATS | 상 | 대상 플랫폼(android)에 해당 없음 |" in part
    assert "**점검자가 고른 증적**\n\n- 플로우 f-1 GET / (-, t)" in part


def test_manual_store_results_and_the_places_left():
    entries = knowledge.manual_stores("android", "com.example.demoapp")
    saved = [{**entries[0], "result": "pass", "note": "보안 하드웨어 안 | 확인\n재확인", "at": "2026-01-01T11:00:00+09:00"},
             {**entries[1], "result": None, "note": "재시험 예정", "at": "2026-01-01T11:10:00+09:00"},
             {**entries[2], "result": None, "note": "", "at": None}]                        # GET /api/manual 의 목록을 그대로 넘겨도 된다
    snap = enrich_snapshot(report_snapshot(report_item("STORAGE-04", "pending")), stores=saved)
    md = render_markdown(snap, ["manual"])
    assert f"## 직접 확인한 저장소 (2곳)" in md and "항목의 판정에는 반영하지 않음" in md
    assert f"| {entries[0]['name']} | 양호 | 보안 하드웨어 안 \\| 확인 재확인 | 2026-01-01T11:00:00+09:00 | {', '.join(entries[0]['items'])} |" in md
    assert f"| {entries[1]['name']} | 미정 | 재시험 예정 |" in md
    left = [line for line in section(md, "## 직접 확인한 저장소").splitlines() if line.startswith("- ")]
    assert f"직접 확인한 결과가 없는 곳 {len(entries) - 2}곳:" in md and len(left) == len(entries) - 2 and left[0] == f"- {entries[2]['name']}"
    assert report_dict(snap)["manual"] == saved
    # 저장한 결과가 없으면 0곳으로 알리고, 결과를 받지 못했으면 절을 만들지 않는다
    none = enrich_snapshot(report_snapshot(), stores=[])
    assert "## 직접 확인한 저장소 (0곳)" in render_markdown(none) and "직접 확인한 저장소" not in render_markdown(report_snapshot())


def test_enrich_snapshot_reads_services_and_survives_their_errors():
    class Service:
        def manual_results(self):
            return [{"id": "and-media", "name": "사진", "result": "fail", "note": "", "at": "t", "items": ["STORAGE-01"]}]

        def dumps(self):
            raise OSError("x")

    snap = report_snapshot()
    out = enrich_snapshot(snap, dumps=Service(), stores=Service())
    assert out["manual"][0]["id"] == "and-media" and "dump_list" not in out and "manual" not in snap
    assert "| 사진 | 취약 | - | t | STORAGE-01 |" in render_markdown(out)


def test_dump_list_section():
    rows = [{"id": "20260101-1", "kind": "files", "label": "앱 파일", "complete": True, "package": "com.example.demoapp", "started": "s", "finished": "f", "error": None,
             "files_total": 12, "skipped_total": 1, "total_bytes": 12345}, {"id": "20260101-2", "kind": "memory", "label": "메모리", "complete": False},
            {"id": "20260101-3", "kind": "dex", "label": "DEX", "complete": True, "error": "연결 | 끊김", "files_total": 0, "skipped_total": 0, "total_bytes": 0}]
    md = "\n".join(dump_lines(rows))
    assert "| 20260101-1 | 앱 파일 | 완료 | com.example.demoapp | 12 | 1 | 12,345 bytes | s | f |" in md
    assert "| 20260101-2 | 메모리 | 끝나지 않음 | - | - | - | - | - | - |" in md and "| 오류: 연결 \\| 끊김 |" in md
    assert dump_lines(None) == [] and "저장한 덤프 없음." in dump_lines([])
    assert "증적 폴더의 dump 폴더 아래, 표의 덤프 이름과 같은 폴더." in md
    snap = enrich_snapshot(report_snapshot(), dumps=rows)
    assert "## 덤프 목록" in render_markdown(snap) and report_dict(snap)["dumps"] == rows


def test_sections_can_be_chosen_and_the_raw_value_notice_stays():
    snap = _p12_snapshot()
    titles = {"summary": "요약", "fail": "취약점", "review": "사람이 확인할 항목", "pass": "양호·해당없음 항목", "items": "항목별 결과", "environment": "점검 환경",
              "hooks": "후킹 관찰", "traffic": "트래픽 요약", "history": "항목별 판정 기록", "evidence": "증적 원문"}
    for name, title in titles.items():
        md = render_markdown(snap, [name])
        assert [line for line in md.splitlines() if line.startswith("## ")] == [f"## {title}"] + (["## 아티팩트"] if name == "environment" else [])
        assert f"\n> {RAW_VALUES_WARNING}\n" in md and f"- 실은 내용: {SECTIONS[name]}\n" in md
    assert "증적:\n" not in render_markdown(snap, "history") and "- 판정: " not in render_markdown(snap, "evidence")
    assert render_markdown(snap) == render_markdown(snap, list(SECTIONS)) and "실은 내용" not in render_markdown(snap)
    assert render_markdown(snap, "traffic, summary") == render_markdown(snap, ("summary", "traffic"))    # 순서는 보고서의 순서
    assert section_ids() == tuple(SECTIONS) and section_ids("fail,fail,") == ("fail",)
    for bad, text in (("fail,<b>", "알 수 없는 보고서 절: <b> → 사용 가능: summary, fail"), ("", "보고서에 넣을 절 없음"), ([], "보고서에 넣을 절 없음")):
        try:
            section_ids(bad)
        except ValueError as e:
            assert text in str(e)
        else:
            raise AssertionError(bad)


def test_rows_kept_while_this_run_waits_are_not_reported_as_outdated():
    """회귀: 이번 실행이 앱 실행이나 통신을 기다리는 동안 남겨 둔 앞선 결과(kept)는 같은 앱의 결과이므로 '재점검 후 확정' 안내에 넣지 않는다."""
    waiting, old = {"status": "review", "stale": "이전 실행 관측", "kept": True}, {"status": "review", "stale": "이전 빌드 결과"}
    kept = report_item("AUTH-08", "review")
    kept["state"]["results"] = {"hook.observe": dict(waiting)}
    assert "현재 앱·판정 기준의 것이 아닌 결과" not in render_markdown(report_snapshot(kept))
    kept["state"]["results"]["adb.logcat"] = old
    assert "> 현재 앱·판정 기준의 것이 아닌 결과가 남은 항목 1건 → 재점검 후 확정: AUTH-08\n" in render_markdown(report_snapshot(kept))
    assert "- 점검 행: [hook.observe] 확인필요 (이전 실행 관측) / [adb.logcat] 확인필요 (이전 빌드 결과)\n" in render_markdown(report_snapshot(kept))


def test_json_report_adds_findings_explanations_and_order():
    snap = report_snapshot(report_item("STORAGE-01", "fail", stored(("user_pw", PASSWORD))), report_item("CODE-12", "review"), platform="ios")
    fail, review = json.loads(render_json(snap))["items"]
    assert fail["findings"][0]["value"] == PASSWORD and fail["findings"][0]["exposed"] is True and fail["findings"][0]["raw"]
    assert fail["explain"] == knowledge.explain("STORAGE-01", "ios") and fail["headline"] == fail["explain"]["title_fail"]
    assert fail["order"] == list(findings.order_key(snap["items"][0], snap["items"][0]["state"], "ios")) and review["findings"] == []
    assert review["suspect"] is False and review["headline"] == knowledge.explain("CODE-12", "ios")["title_review"]
    assert "```swift\n" in render_markdown(snap)                                    # 고치는 코드도 플랫폼을 따른다


# ---------------------------------------------------------------------------- 앱이 만든 값은 원문대로 보이고 문서 구조를 바꾸지 못한다

HOSTILE = ["a|b||c\\|d\\", "`x` ``y`` ```", "값\n## 가짜 제목\n- 목록\n```\n<script>alert(1)</script>", "<img src=http://evil.test/x> <!-- &lt; &#35;", "[클릭](http://evil.test) ![그림](http://evil.test/a.png)",
           "*굵게* __밑줄__ ~~취소~~ _기울임_", "| 가짜 | 표 |\r\n|---|---|\r\n| 1 | 2 |", "1. 목록 \x1b[2J \u202e", "    들여쓴 코드\n\n> 인용", "--> ]]> <?php ?> </details>", "[x]: http://evil.test \"t\"", "\t`|`\\`|\\\\|"]


def filled(value: str) -> dict:
    """앱·점검자·서비스가 정하는 모든 자리에 같은 값을 넣은 스냅샷."""
    one = value.replace("\n", " ")
    snap = report_snapshot(
        report_item("STORAGE-01", "fail", {**stored(("user_pw", value), (one, value), path=one), "custom.x": checked("review", value, f"[{one}] a.java:3: {value}")},
                    note=value, auto_summary=f"{value} 요약", locked=True, updated_by=value, note_manual=True, history=[{"ts": "t", "by": value, "status": "fail", "note": value, "kind": "note"}],
                    pinned=[{"kind": value, "ref": value, "label": value, "note": value, "ts": "t"}]),
        report_item("AUTH-08", "review", stored(("token", value), status="review"), note=value), report_item("CODE-12", "review", title=one, note=value, note_manual=True),
        report_item("CODE-10", "pass", title=one, note=value), report_item("CUSTOM-01", "fail", title=one), report_item("RESILIENCE-01", "error", note=value))
    snap["items"][4]["description"] = value
    snap.update(project=value, backend=value, device={"connected": True, "detail": value, "since": None},
                environment={"check": value, "summary": value, "evidence": [value], "backend": value, "ts": "t"},
                artifact={"path": value, "exists": True, "version": value, "package": value, "signer": {"dn": value}, "notes": [value]},
                hooks={"state": "attached", "session_id": value, "message": value, "detail": value, "evidence_dir": value, "restored_from": value, "device": {"id": value},
                       "frida": {"host": value}, "bypass_intervals": [{"name": value}], "scripts": [{"name": value, "origin": value, "mode": value, "state": value, "items": [value]}]},
                traffic={"session_list": [{"id": value, "app": value, "device": value, "ca_trust": value, "tweaks": [value], "proxy": {"tool": value, "transport": value}}],
                         "host_rows": [{"host": value, "class": value, "count": 1}], "import_list": [{"kind": value, "file": value}], "evidence_dir": value})
    snap["target"]["package"] = value
    snap["checklist"]["name"] = value
    return enrich_snapshot(snap, dumps=[{"id": value, "label": value, "error": value, "package": value}], stores=[{"id": "x", "name": value, "result": "fail", "note": value, "items": []}])


def parsed(md: str) -> tuple[list, set[str]]:
    """GFM 표를 켠 CommonMark 해석기로 읽은 블록 구조와 링크."""
    tokens = MarkdownIt("commonmark").enable(["table", "strikethrough"]).parse(md)
    inline = [child for token in tokens for child in token.children or []]
    assert not [t.type for t in tokens + inline if t.type in ("html_block", "html_inline", "image", "s_open")]
    return [(t.type, t.tag, t.level) for t in tokens if t.type != "hr"], {t.attrs["href"] for t in inline if t.type == "link_open"}


def test_hostile_values_do_not_change_the_document():
    plain, links = parsed(render_markdown(filled("plain")))
    assert sum(kind == "table_open" for kind, _, _ in plain) >= 12
    for value in HOSTILE:
        one = " ".join(value.split()) or "x"                                  # 여러 줄 의견은 인용 문단이 늘 수 있어 줄 수가 같은 값으로 비교
        assert parsed(render_markdown(filled(one))) == (plain, links), value
        md = render_markdown(filled(value))
        blocks, found = parsed(md)
        assert found == links and [b for b in blocks if b[0] in ("heading_open", "table_open", "td_open", "fence")] == \
            [b for b in plain if b[0] in ("heading_open", "table_open", "td_open", "fence")], value


def test_escaped_text_and_code_render_the_original_characters():
    def last_cell(text: str) -> list:
        tokens = MarkdownIt("commonmark").enable("table").parse(f"| a | b |\n|---|---|\n| 앞 | {text} |\n")
        cells = [t for t in tokens if t.type == "inline"]
        assert len(cells) == 4, text
        return cells[-1].children

    for value in (*HOSTILE, "`", "``", " ` ", " x ", "a\\", "snake_case_name", "a < b && c", "C:\\Users\\.cache", "**`**", "&amp;copy;"):
        shown = " ".join(value.replace("\r\n", "\n").split("\n")).strip()
        text = "".join(t.content for t in last_cell(_md_cell(value)))
        assert " ".join(text.split()) == " ".join(shown.replace("\x1b", "\\x1b").replace("\u202e", "\\u202e").split()), value
        code = last_cell(_code(value, cell=True))
        assert [t.type for t in code] == ["code_inline"], value
        assert code[0].content == value.replace("\r\n", "\\n").replace("\n", "\\n").replace("\x1b", "\\x1b").replace("\u202e", "\\u202e"), value
    assert _text("snake_case_name a < b [태그] 값") == "snake_case_name a < b [태그] 값"             # 뜻 없는 기호는 그대로 두어 원문도 읽힌다


def test_huge_values_stay_bounded_in_tables_and_whole_in_the_evidence():
    huge = "A1b2" * 50_000
    snap = report_snapshot(report_item("STORAGE-01", "fail", stored(("user_pw", huge))))
    md = render_markdown(snap, ["summary", "fail"])
    assert len(md) < 20_000 and "(전체 200,000자)" in md and "(줄인 값의 전체는 JSON 보고서 참조)" in md
    assert huge in render_markdown(snap, "evidence") and report_dict(snap)["items"][0]["findings"][0]["value"] == huge
