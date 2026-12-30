#!/usr/bin/env python3
"""체크리스트 YAML 을 사람이 읽는 Markdown 문서(docs/CHECKLIST.md)로 내보낸다.

사용법:
  python scripts/export_checklist.py                         # xraygun/checklists/mobile_masvs_ko.yaml → docs/CHECKLIST.md
  python scripts/export_checklist.py --checklist F --out G   # 다른 체크리스트·출력 경로
  python scripts/export_checklist.py --check                 # 문서가 최신인지 확인만 (다르면 종료 코드 1)

문서 구성:
  1. 개요 (체크리스트 이름·버전, 표준 버전, 항목 수 통계, 수동 점검표에 두는 항목)
  2. 그룹별 항목 표: ID, 항목, 심각도, 방식, 플랫폼, MASVS, MASWE, MASTG, Top10, 점검 코드(covers), 자동 점검 플러그인(주기·시간 상한;
     hook.observe 는 연결 후킹 스크립트 (scripts=a, b), 증적 전용(evidence_only) hook.*·flow.* 스펙은 (증적) 표기)
  3. 커버리지 매트릭스: MASVS 컨트롤 → 항목 ID, MASWE ID → 항목 ID, Mobile Top 10 → 항목 ID
  4. 플랫폼 상세 점검 코드(28개) → 항목 ID
출력은 결정적이다 (생성 시각을 기록하지 않으므로 입력이 같으면 내용이 같다).
"""
from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from xraygun.models import METHOD_KO, SEVERITY_KO
from xraygun.standards import MTOP10_TITLES, maswe_index

DEFAULT_CHECKLIST = ROOT / "xraygun" / "checklists" / "mobile_masvs_ko.yaml"
DEFAULT_OUT = ROOT / "docs" / "CHECKLIST.md"

# MASVS v2.1.0 컨트롤 (카테고리 순서, 컨트롤 수)
MASVS_CONTROLS: tuple[tuple[str, int], ...] = (
    ("STORAGE", 2), ("CRYPTO", 2), ("AUTH", 3), ("NETWORK", 2), ("PLATFORM", 3), ("CODE", 4), ("RESILIENCE", 4), ("PRIVACY", 4),
)
ALL_MASVS: list[str] = [f"MASVS-{cat}-{i}" for cat, n in MASVS_CONTROLS for i in range(1, n + 1)]
MTOP10_ORDER: list[str] = [f"M{i}" for i in range(1, 11)]

# 플랫폼 상세 점검 코드 (docs/SPEC.md 4절)
COVERS: tuple[tuple[str, str], ...] = (
    ("COMMON-01", "하드코딩 시크릿/API 키/자격증명 (APK/IPA 디컴파일·strings 분석)"),
    ("COMMON-02", "민감 데이터 평문 저장 (SharedPreferences/UserDefaults, SQLite, 파일)"),
    ("COMMON-03", "로그·크래시 리포트·클립보드·스크린샷/백그라운드 스냅샷 민감정보 노출"),
    ("COMMON-04", "약한 암호 알고리즘(MD5, SHA1, DES, RC4, ECB) 및 하드코딩 키/IV"),
    ("COMMON-05", "TLS 1.2 이상 강제, 인증서 검증 비활성화, Certificate Pinning 구현 및 우회 가능성"),
    ("COMMON-06", "인증·세션 관리 (토큰 저장 위치, 만료, 갱신, 서버 측 인가)"),
    ("COMMON-07", "입력값 검증 (로컬 DB, WebView, Intent/URL Scheme)"),
    ("COMMON-08", "서드파티 SDK·라이브러리 SCA (알려진 취약점, 악성 여부)"),
    ("COMMON-09", "디버그 빌드 설정 잔존"),
    ("COMMON-10", "프라이버시 정책·스토어 선언과 실제 동작 일치"),
    ("AND-01", "AndroidManifest.xml: exported 명시·보호, allowBackup/dataExtractionRules, debuggable, networkSecurityConfig"),
    ("AND-02", "Network Security Config: cleartextTrafficPermitted, 사용자 인증서 신뢰, pin-set"),
    ("AND-03", "Android Keystore 사용 및 키 접근 제한"),
    ("AND-04", "Content Provider/Activity/Service/Broadcast Receiver 노출 및 권한 검증"),
    ("AND-05", "FileProvider 경로 제한"),
    ("AND-06", "WebView 설정 (setAllowFileAccess, JavaScript Interface 등)"),
    ("AND-07", "Play Integrity API(SafetyNet) 사용 및 서버 측 검증"),
    ("AND-08", "루트 탐지·에뮬레이터 탐지·난독화(R8/ProGuard)"),
    ("AND-09", "targetSdkVersion 최신성"),
    ("IOS-01", "Keychain 접근성 클래스 (kSecAttrAccessibleWhenUnlockedThisDeviceOnly 등)"),
    ("IOS-02", "Data Protection Class (NSFileProtectionComplete 등)"),
    ("IOS-03", "ATS 활성화 및 NSAllowsArbitraryLoads"),
    ("IOS-04", "릴리즈 빌드 get-task-allow entitlement 부재"),
    ("IOS-05", "URL Scheme / Universal Links 보안"),
    ("IOS-06", "App Attest(DeviceCheck) 사용 및 서버 측 검증"),
    ("IOS-07", "Privacy Manifest 및 Required Reason API 선언 일치"),
    ("IOS-08", "백그라운드 스냅샷 마스킹 (UIApplicationUserDidTakeScreenshotNotification 등)"),
    ("IOS-09", "탈옥 탐지 구현"),
)
COVERS_DESC: dict[str, str] = dict(COVERS)

BUILTIN_PREFIX = "builtin:"
EVIDENCE_LABEL_PREFIXES = ("hook.", "flow.")
PROBE_DEFAULT = "hook_detection_probe_{platform}"

GENERATED_NOTE = ("자동 생성 문서. `python scripts/export_checklist.py` 로 다시 생성하며 직접 수정하지 않는다. "
                  "원본은 `xraygun/checklists/parts/*.yaml` (병합: `python scripts/merge_checklist.py`).")


# --------------------------------------------------------------------------- 보조

def cell(text: Any) -> str:
    """Markdown 표 셀: 파이프와 줄바꿈을 치환한다. 빈 값은 '-'."""
    s = " ".join(str(text if text is not None else "").split())
    return s.replace("|", "\\|") if s else "-"


def ids(value: Any) -> list[str]:
    """문자열 또는 목록을 대문자 ID 목록으로 정규화한다."""
    if value is None:
        return []
    if isinstance(value, str):
        value = [value]
    return [str(v).strip().upper() for v in value if str(v).strip()]


def platforms(item: dict[str, Any]) -> list[str]:
    p = item.get("platform") or []
    return [p] if isinstance(p, str) else [str(x) for x in p]


def script_refs(params: dict[str, Any]) -> list[str]:
    """hook.observe 의 스크립트 참조 목록 (scripts 목록 또는 script 문자열, builtin: 접두사 제거)."""
    raw = params.get("scripts")
    if raw is None or raw == []:
        raw = [params["script"]] if params.get("script") else []
    elif isinstance(raw, str):
        raw = [raw]
    out: list[str] = []
    for ref in raw:
        text = str(ref).strip()
        if text.startswith(BUILTIN_PREFIX):
            text = text[len(BUILTIN_PREFIX):]
        if text and text not in out:
            out.append(text)
    return out


def check_labels(item: dict[str, Any], *, scripts: bool = True) -> list[str]:
    """자동 점검 플러그인 표기: 이름, ios.entitlements 의 check 값, hook.observe 의 연결 스크립트(scripts=True 일 때, builtin: 제거),
    증적 전용 hook.*·flow.* 스펙의 (증적), 주기(초, 최소 간격), 시간 상한(초, check 정의의 timeout). hook.probe 는 이름만 표기."""
    raw = item.get("checks") or []
    if isinstance(raw, (str, dict)):
        raw = [raw]
    labels: list[str] = []
    for c in raw:
        if isinstance(c, str):
            name, params, interval, timeout = c, {}, None, None
        else:
            name = str(c.get("name") or c.get("check") or "?")
            params = c.get("params") or {}
            interval = c.get("interval")
            timeout = c.get("timeout")
        label = name
        if name == "ios.entitlements" and params.get("check"):
            label += f" (check={params['check']})"
        if scripts and name == "hook.observe":
            refs = script_refs(params)
            if refs:
                label += f" (scripts={', '.join(refs)})"
        if name.startswith(EVIDENCE_LABEL_PREFIXES) and params.get("evidence_only") is True:
            label += " (증적)"
        if interval:
            label += f" (주기 {int(interval)}초)"
        if timeout:
            label += f" (상한 {int(timeout)}초)"
        if label not in labels:
            labels.append(label)
    return labels


def spec_summary(items: list[dict[str, Any]]) -> dict[str, Any]:
    """점검 스펙 집계: 전체, 주기 지정(interval), hook.*, flow.* 스펙 수와 연결 후킹 스크립트 이름
    (hook.observe 의 scripts·script, hook.probe 의 script 또는 항목 플랫폼별 기본 프로브)."""
    out: dict[str, Any] = {"specs": 0, "periodic": 0, "hook": 0, "flow": 0, "scripts": set()}
    for it in items:
        raw = it.get("checks") or []
        if isinstance(raw, (str, dict)):
            raw = [raw]
        for c in raw:
            name = str(c if isinstance(c, str) else (c.get("name") or c.get("check") or ""))
            params = (c.get("params") or {}) if isinstance(c, dict) else {}
            out["specs"] += 1
            out["periodic"] += int(isinstance(c, dict) and c.get("interval") is not None)
            out["hook"] += int(name.startswith("hook."))
            out["flow"] += int(name.startswith("flow."))
            if name == "hook.observe":
                out["scripts"].update(script_refs(params))
            elif name == "hook.probe":
                probe = str(params.get("script") or "").strip()
                if probe.startswith(BUILTIN_PREFIX):
                    probe = probe[len(BUILTIN_PREFIX):]
                out["scripts"].update([probe] if probe else [PROBE_DEFAULT.format(platform=p) for p in platforms(it)])
    return out


def anchor(text: str) -> str:
    return f'<a id="{text}"></a>'


def table(headers: list[str], rows: list[list[str]]) -> list[str]:
    return ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)] + ["| " + " | ".join(r) + " |" for r in rows]


# --------------------------------------------------------------------------- 렌더링

def render(data: dict[str, Any], source_name: str) -> str:
    items: list[dict[str, Any]] = list(data.get("items") or [])
    groups: list[dict[str, Any]] = list(data.get("groups") or [])
    standards = data.get("standards") or {}
    maswe = maswe_index()

    by_group: dict[str, list[dict[str, Any]]] = {}
    for it in items:
        gid = str(it.get("group") or str(it.get("id", "")).split("-")[0]).upper()
        by_group.setdefault(gid, []).append(it)
    # groups 에 선언되지 않은 그룹이 items 에만 있으면 뒤에 덧붙인다
    known = {str(g.get("id")).upper() for g in groups}
    for gid in by_group:
        if gid not in known:
            groups.append({"id": gid, "title": gid, "description": "", "masvs": []})

    method_counts = Counter(str(it.get("method", "manual")) for it in items)
    severity_counts = Counter(str(it.get("severity", "medium")) for it in items)
    platform_counts = Counter("both" if len(platforms(it)) > 1 else (platforms(it) or ["?"])[0] for it in items)
    plugin_names: set[str] = set()
    for it in items:
        for label in check_labels(it, scripts=False):
            plugin_names.add(label.split(" ", 1)[0])
    specs = spec_summary(items)
    listed = [str(it.get("id")) for it in items if it.get("manual_list") is True]
    maswe_ids = {w for it in items for w in ids(it.get("maswe"))}
    mastg_ids = {t for it in items for t in ids(it.get("mastg"))}

    out: list[str] = []
    out += [f"# {data.get('name', source_name)}", "", GENERATED_NOTE, "",
            f"- 원본: `{source_name}` (버전 {data.get('version', '-')})",
            (f"- 표준: OWASP MASVS {standards.get('masvs', '-')} / MASWE {standards.get('maswe', '-')} / "
             f"MASTG {standards.get('mastg', '-')} / Mobile Top 10 {standards.get('mobile_top10', '-')}"),
            (f"- 항목 {len(items)}개 / 그룹 {len(groups)}개 / 참조 MASWE {len(maswe_ids)}개 / 참조 MASTG 테스트 {len(mastg_ids)}개 / "
             f"사용 플러그인 {len(plugin_names)}종"), ""]
    out += ["## 통계", ""]
    out += table(["구분", "값"], [
        ["방식", ", ".join(f"{METHOD_KO.get(m, m)} {method_counts[m]}" for m in ("auto", "hybrid", "manual") if method_counts[m])],
        ["심각도", ", ".join(f"{SEVERITY_KO.get(s, s)} {severity_counts[s]}" for s in ("high", "medium", "low", "info") if severity_counts[s])],
        ["플랫폼", ", ".join(f"{label} {platform_counts[key]}" for key, label in
                            (("both", "android+ios"), ("android", "android 전용"), ("ios", "ios 전용")) if platform_counts[key])],
        ["자동 점검 스펙", (f"전체 {specs['specs']}, 주기 지정 {specs['periodic']}, 후킹 hook.* {specs['hook']}, "
                       f"트래픽 flow.* {specs['flow']}")],
        ["후킹 스크립트", f"{len(specs['scripts'])}종 연결"],
        ["수동 점검표", f"{len(listed)}개: {', '.join(listed)}" if listed else "없음"],
    ])
    out += ["", ("표기: 심각도 상/중/하/정보 = high/medium/low/info, 방식 자동/자동+수동/수동 = auto/hybrid/manual. "
                 "점검 코드는 플랫폼 상세 점검 코드(아래 표)이며 자동 점검 플러그인 뒤의 주기는 모니터링 실행의 최소 간격(초, 실행 완료 시점부터 계산), "
                 "상한은 플러그인 1회 실행 시간 상한(초, 생략 시 엔진 기본 120)이다. "
                 "항목 설명과 수동 점검 절차(howto)는 `xraygun items --json` 또는 TUI·대시보드 상세 패널에서 확인한다. "
                 "hook.observe 뒤의 scripts 는 연결 후킹 스크립트(내장 이름 또는 custom/ 경로), (증적) 은 판정 없이 증적만 남기는 스펙 표시. "
                 "flow.* 는 캡처 세션의 프록시 플로우를 평가하며 flow.pinning 은 항목별 CA 신뢰 단계 세션"
                 "(NETWORK-04 none, NETWORK-05 user, NETWORK-06 system)만 판정 근거로 사용. "
                 "수동 점검표의 항목은 도구만으로 확실하게 판정할 수 없는 항목이다. 자동 점검이 취약이나 오류를 낼 때만 결과로 옮기고, 의심할 근거는 점검표 안에 단서로 남긴다."), ""]

    out += ["## 목차", ""]
    for g in groups:
        gid = str(g.get("id")).upper()
        out.append(f"- [{g.get('title', gid)}](#group-{gid}) ({len(by_group.get(gid, []))}개)")
    out += ["- [표준 커버리지](#coverage)", "- [플랫폼 상세 점검 코드](#covers)", ""]

    headers = ["ID", "항목", "심각도", "방식", "플랫폼", "MASVS", "MASWE", "MASTG", "Top10", "점검 코드", "자동 점검 플러그인"]
    for g in groups:
        gid = str(g.get("id")).upper()
        gi = by_group.get(gid, [])
        out += [anchor(f"group-{gid}"), "", f"## {g.get('title', gid)}", ""]
        if g.get("description"):
            out += [str(g["description"]).strip(), ""]
        controls = ids(g.get("masvs"))
        if controls:
            out += ["MASVS 컨트롤: " + ", ".join(controls), ""]
        rows = []
        for it in gi:
            rows.append([
                cell(it.get("id")), cell(it.get("title")),
                cell(SEVERITY_KO.get(str(it.get("severity")), it.get("severity"))),
                cell(METHOD_KO.get(str(it.get("method")), it.get("method"))),
                cell(", ".join(platforms(it))), cell(str(it.get("masvs") or "").upper()),
                cell(", ".join(ids(it.get("maswe")))), cell(", ".join(ids(it.get("mastg")))),
                cell(", ".join(ids(it.get("mtop10")))), cell(", ".join(ids(it.get("covers")))),
                cell(", ".join(check_labels(it))),
            ])
        out += table(headers, rows) + [""]

    # ---- 커버리지
    out += [anchor("coverage"), "", "## 표준 커버리지", "",
            ("체크리스트가 각 표준 식별자를 어느 항목으로 다루는지 나타낸다. 모든 MASVS 컨트롤(24개)과 MASWE 약점(78개)은 "
             "최소 1개 항목에 매핑되어야 하며 `python scripts/validate_checklist.py` 가 이를 검증한다."), ""]

    out += ["### MASVS 컨트롤 → 항목", ""]
    masvs_map: dict[str, list[str]] = {c: [] for c in ALL_MASVS}
    for it in items:
        c = str(it.get("masvs") or "").upper()
        if c:
            masvs_map.setdefault(c, []).append(str(it.get("id")))
    rows = [[c, str(len(v)), cell(", ".join(v)) if v else "(미커버)"] for c, v in masvs_map.items()]
    out += table(["MASVS 컨트롤", "항목 수", "항목 ID"], rows) + [""]

    out += ["### MASWE 약점 → 항목", ""]
    maswe_map: dict[str, list[str]] = {w: [] for w in sorted(maswe)}
    for it in items:
        for w in ids(it.get("maswe")):
            maswe_map.setdefault(w, []).append(str(it.get("id")))
    rows = []
    for w, v in maswe_map.items():
        info = maswe.get(w) or {}
        rows.append([w, cell(info.get("title", w)), cell(info.get("category", "")), str(len(v)),
                     cell(", ".join(v)) if v else "(미커버)"])
    out += table(["MASWE ID", "제목", "카테고리", "항목 수", "항목 ID"], rows) + [""]

    out += ["### Mobile Top 10 2024 → 항목", ""]
    top_map: dict[str, list[str]] = {m: [] for m in MTOP10_ORDER}
    for it in items:
        for m in ids(it.get("mtop10")):
            top_map.setdefault(m, []).append(str(it.get("id")))
    rows = [[m, cell(MTOP10_TITLES.get(m, m)), str(len(v)), cell(", ".join(v)) if v else "(미커버)"] for m, v in top_map.items()]
    out += table(["ID", "제목", "항목 수", "항목 ID"], rows) + [""]
    out += ["항목이 있다는 것은 휴대폰에서 볼 수 있는 부분을 점검한다는 뜻이다. 서버의 권한 확인(M3)과 입력 검증(M4), 개발·배포 과정의 공급망 관리(M2), 위조 앱의 유통 감시(M7), "
            "클라우드와 백엔드 설정(M8), 서버의 키 관리(M10)는 이 도구로 확인할 수 없으므로 서버 점검과 담당자 확인이 따로 필요하다.", ""]

    # ---- 플랫폼 상세 점검 코드
    out += [anchor("covers"), "", "## 플랫폼 상세 점검 코드 → 항목", "",
            f"docs/SPEC.md 4절의 플랫폼 상세 점검 코드 {len(COVERS)}개. 체크리스트 항목의 `covers` 필드(로드 시 `covers:<코드>` 태그)로 매핑한다.", ""]
    covers_map: dict[str, list[str]] = {c: [] for c, _ in COVERS}
    for it in items:
        for c in ids(it.get("covers")):
            covers_map.setdefault(c, []).append(str(it.get("id")))
    rows = [[c, cell(COVERS_DESC.get(c, "")), str(len(v)), cell(", ".join(v)) if v else "(미커버)"] for c, v in covers_map.items()]
    out += table(["코드", "내용", "항목 수", "항목 ID"], rows) + [""]

    if notes := [str(standards[key]) for key in ("license_note", "snapshot_note") if standards.get(key)]:
        out += ["## 출처 고지", "", *notes, ""]
    return "\n".join(out).rstrip() + "\n"


# --------------------------------------------------------------------------- 진입점

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="체크리스트 YAML → Markdown 문서 생성")
    ap.add_argument("--checklist", default=str(DEFAULT_CHECKLIST), help=f"입력 체크리스트 YAML (기본 {DEFAULT_CHECKLIST.relative_to(ROOT)})")
    ap.add_argument("--out", default=str(DEFAULT_OUT), help=f"출력 Markdown 경로 (기본 {DEFAULT_OUT.relative_to(ROOT)})")
    ap.add_argument("--check", action="store_true", help="출력 파일을 갱신하지 않고 최신 여부만 확인 (다르면 종료 코드 1)")
    args = ap.parse_args(argv)

    src = Path(args.checklist)
    try:
        data = yaml.safe_load(src.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as e:
        print(f"[error] 체크리스트 읽기 실패: {src}: {e}", file=sys.stderr)
        return 1
    if not isinstance(data, dict) or not data.get("items"):
        print(f"[error] items 가 없는 체크리스트: {src}", file=sys.stderr)
        return 1
    try:
        source_name = src.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        source_name = str(src)
    text = render(data, source_name)
    out = Path(args.out)
    if args.check:
        current = out.read_text(encoding="utf-8") if out.is_file() else None
        if current == text:
            print(f"최신 상태: {out}")
            return 0
        print(f"[error] {out} 이(가) 체크리스트와 다름 → python scripts/export_checklist.py 로 재생성", file=sys.stderr)
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    items = data.get("items") or []
    print(f"생성 완료: 항목 {len(items)}개, 그룹 {len(data.get('groups') or [])}개 → {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
