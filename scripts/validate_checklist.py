#!/usr/bin/env python3
"""체크리스트(YAML 전체 또는 조각)의 형식/표준 매핑/커버리지/표현 규칙을 검증한다.

사용법:
  python scripts/validate_checklist.py xraygun/checklists/mobile_masvs_ko.yaml           # 전체 검증(커버리지 포함)
  python scripts/validate_checklist.py --part xraygun/checklists/parts/01_storage.yaml    # 조각 검증(커버리지 제외)
  python scripts/validate_checklist.py --scripts-dir hooks my_checklist.yaml             # 프로젝트 후킹 스크립트 이름도 허용
  python scripts/validate_checklist.py --hooks-table                                     # docs/HOOKS.md 17절 내장 스크립트 표 행 출력
종료 코드 0 = 통과, 1 = 오류 있음.

검사 규칙 (오류):
- manual_list(수동 점검표에 두는 항목)는 YAML 불리언. 문자열 "true" 는 오류.
- 항목 필수 필드, ID 형식, 표준 ID(MASVS/MASWE/MASTG/Mobile Top 10), platform/severity/method 값, interval(5 이상 정수),
  timeout(5 이상 3600 이하 정수, 초; 플러그인 1회 실행 상한, 생략 시 엔진 기본 120초).
- check 매핑의 키는 name|check, params, interval, timeout 만 허용(오타 방지). 한 항목 안의 check 이름 중복 금지(결과가 스펙 이름으로
  저장되므로 hook.observe 는 scripts 목록으로 통합).
- 플러그인 등록 여부와 params 키(PLUGIN_PARAM_KEYS, 공통 키 COMMON_PARAM_KEYS): source.grep 은 max_files·exclude_prefixes, ios.binary_strings 는
  scope(all|main)·review_patterns·linked_frameworks(그 기능에 필요한 시스템 프레임워크 이름 목록, 링크되면 미발견은 확인필요) 까지 허용. 두 플러그인의 framework_neutral(YAML 불리언)은 매니페스트·NSC 등 플랫폼 선언만으로 판정이 끝나 앱 프레임워크(Flutter·React Native 등)와 무관한 행에만 쓴다. absent_status 는 match_is_fail/match_is_review 에서 pass|review|fail, match_is_pass 에서 review|fail.
  source.grep 의 usage_patterns·native_patterns 는 patterns 와 같은 형식이고, script_patterns·smali_patterns(YAML 불리언)는 patterns 가 그 문법에서도
  약점을 찾는 행에만 쓴다. native_opaque(YAML 불리언)는 정적 링크하면 이름이 남지 않는 기능(암호·난수)의 행에 쓴다. 정규식 목록의 원소 매핑은 regex·desc·flags(i) 키만 허용한다(따옴표 없는 desc 의 쉼표 뒤가 잘리는 오타 방지).
  source.grep 의 patterns 원소에는 exts(적용할 확장자 목록, 행의 exts 와 겹쳐야 함), multiline(true, 파일 전체 검색), origin(호출 대상의 출처 조건:
  weak·guarded 정규식과 desc, 선택 call 정규식), where(일치한 자리의 조건, source_grep.WHERE 의 이름)도 쓸 수 있다. origin 과 where 는
  multiline: true 인 match_is_fail 원소 전용이다. review_patterns 는 review_summary 와 함께 지정하고,
  app_code_only(YAML 불리언)는 match_is_fail·match_is_review 행에만 쓴다. harmless(취약으로 세지 않을 일치의 규칙 이름 목록, source_grep.HARMLESS)는
  match_is_fail 행에만 쓴다.
  usage_patterns·review_patterns 원소에는 safe(안전이 코드에서 확인되는 형태의 정규식 또는 그 목록), requires(파일에 함께 있어야 하는 정규식),
  target_sdk_max(1 이상 정수), exts(적용할 확장자 목록), library(true, 라이브러리 코드에서도 찾음), unseen_class(true, 그룹 cls 의 클래스 본문을
  점검하지 못했을 때만 셈)도 쓸 수 있다. 정규식은 모두 여러 줄 모드로 컴파일되어야 한다.
  manifest.permissions 의 extra_dangerous 와 adb.flag_secure 의 sensitive_screens(액티비티 이름, * 는 아무 글자)는 문자열 목록, adb.sqlite_scan 의 include_wal 과 adb.flag_secure 의 strict_windows 는
  YAML 불리언(true|false). adb.webview_debug 는 params 없이 interval 만 지정한다.
- params 값 형식: BOOL_PARAMS(YAML 불리언), STR_LIST_PARAMS(문자열 목록), INT_PARAMS·FLOAT_PARAMS(범위), ENUM_PARAMS(허용값),
  PATTERN_PARAMS(정규식 형식, flow.* 의 session 은 current|latest|all|unsessioned|cap-YYYYmmdd-HHMMSS|cap-demo),
  REGEX_PARAMS(컴파일 가능한 정규식 문자열), PATTERN_LIST_PARAMS({regex, desc} 매핑 목록).
- 후킹·트래픽 스펙(hook.*·flow.*): interval 필수(hook.* 15 이상 30 이하, flow.* 20 이상 60 이하)와 timeout 필수(hook.* 30 이하,
  flow.* 60 이하). flow.pinning 은 NETWORK-04/05/06 전용.
- hook.observe: scripts(목록) 또는 script(문자열) 중 하나 필수. 참조 형식은 이름·builtin:이름(내장, 플랫폼 접미사 보완 허용) 또는
  custom/파일.js(실행 시 프로젝트 hooks/ 기준 해석 → 경고만). 내장 이름은 xraygun/hooks/builtin 카탈로그(또는 --scripts-dir 의 프로젝트
  스크립트)에 있어야 하고 항목 platform 과 스크립트 플랫폼이 겹쳐야 한다. 우회(bypass_*) 스크립트는 scripts 에 지정할 수 없고
  suspend_on(이름 또는 fnmatch 글롭)으로 판정 보류만 지정한다. fail_tags·review_tags·pass_tags·fail_tags_unless 의 태그는 내장
  스크립트의 고정 태그 어휘(SCRIPT_TAGS, DESIGN §5.6)와 공통 태그(sensitive, raw, unsupported, undetermined) 안에 있어야 한다. args 는 4 KiB 이하
  매핑. hook.probe 의 script 는 probe 모드 스크립트.
- 요약 문구 형식(CLA-11): source.grep / ios.binary_strings 의 match_is_fail·match_is_review 모드는 fail_summary(그대로 출력)와
  pass_summary 에 판단 절(→)이 있어야 하고, match_is_pass 모드의 pass_summary 에는 → 가 없어야 한다(플러그인이 건수와 판단 절을
  덧붙임). absent_summary 는 모드와 무관하게 → 가 있어야 한다. hook.observe 의 summary_fail·summary_review·summary_pass·absent_summary
  는 → 필수, 느낌표·물결표·금지 화살표·이모지·서술형 종결·금지 단어 불가, 자리표시자는 {n} {k} {u} {d} {e} {s} {tags} {apis} {scripts} 만.
  플러그인이 런타임에 기본 판단 절을 덧붙이더라도 YAML 자체가 표현 규칙을 만족해야 한다.
- 부재 판정 문구(GAP R2-04): absent_status: pass 인 hook.observe 의 absent_summary 판단 절(→ 뒤)은 없음·미사용·미적용·정상·안전·양호로 끝날 수
  없다. 미관측은 점검자가 그 기능을 수행하지 않았을 가능성을 포함하므로 '수행한 기능 범위에서 … 미확인, … 수행 후 재평가' 형태로 쓴다
  (CATEGORICAL_ABSENT_ENDINGS; 추정·확인·재평가·대조 등으로 끝나는 한정·지시 문구는 허용).
- fail_as_review(source.grep 의 match_is_fail 모드·adb.prefs_plaintext·adb.sqlite_scan·ios.storage_scan): 취약을 확인필요로 낮추고 요약의 판단 절로 쓰는 문구. 비어 있지 않고 → 가 없는 문자열.
- 문장 표현 규칙: 항목 title·description·howto 와 모든 스펙의 요약 문구(*_summary, summary_*, fail_as_review)·정규식 목록 desc 에 이모지, 금지 기호(느낌표·물결표,
  전각 ！～〜, → 외 화살표 ← ↔ ⇒ -> =>), 서술형 종결(합니다·습니다·입니다·됩니다·세요·십시오·해요·예요, 어절 끝의 어요·아요·에요·여요), 금지 단어
  (AI·인공지능·스마트)와 BANNED 표현(혁신·멋진·ㅎㅎ) 불가. 범위는 – 로 표기(5–3600). hook.observe 요약 문구는 아래 자리표시자 규칙과 함께 검사.
- refs URL(UI-15): http:// 또는 https:// 로 시작.
- 표준 매핑 일관성(CLB-01/REQ-05): 항목이 인용한 MASTG 테스트의 공식 소속 MASWE 가 항목 maswe 와 교집합을 가져야 한다
  (인덱스에 소속 MASWE 가 없는 테스트는 제외).
- 전체 모드: MASWE 78개·MASVS 24개·플랫폼 상세 점검 코드 28개 커버리지. 조각 모드(--part): 해당 카테고리 MASWE·MASVS 커버리지.
경고: 로스터에 있으나 아직 등록되지 않은 플러그인(--part), custom/ 스크립트 참조, 스크립트 머리말 items 에 없는 항목에 연결된 내장 스크립트,
  스펙 태그를 내며 머리말 items 로 항목에 연결된 플랫폼의 내장 스크립트가 scripts 에 빠진 경우(그 플랫폼에서 그 태그는 영구 미관측, GAP SEM-01).
"""
from __future__ import annotations

import argparse
import functools
import json
import re
import string
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from xraygun.checks import REGISTRY
from xraygun.checks.code_scope import effective_exts
from xraygun.checks.flow import TRACKING_VERDICT_ITEMS
from xraygun.checks.source_grep import DEFAULT_EXTS, HARMLESS, WHERE
from xraygun.flows.model import PIN_ITEMS, SESSION_PARAM_RX, parse_iso
from xraygun.hooks.protocol import TAG_RX
from xraygun.hooks.scripts import BUILTIN_REF_PREFIX, builtin_catalog, scan_scripts
from xraygun.standards import mastg_index, maswe_index

CATS = ["STORAGE", "CRYPTO", "AUTH", "NETWORK", "PLATFORM", "CODE", "RESILIENCE", "PRIVACY"]
MASVS_CONTROLS = {"STORAGE": 2, "CRYPTO": 2, "AUTH": 3, "NETWORK": 2, "PLATFORM": 3, "CODE": 4, "RESILIENCE": 4, "PRIVACY": 4}
ALL_MASVS = {f"MASVS-{c}-{i}" for c, n in MASVS_CONTROLS.items() for i in range(1, n + 1)}
MTOP10 = {f"M{i}" for i in range(1, 11)}
COVERS = (
    [f"COMMON-{i:02d}" for i in range(1, 11)] + [f"AND-{i:02d}" for i in range(1, 10)] + [f"IOS-{i:02d}" for i in range(1, 10)]
)
EMOJI = re.compile("[\U0001F300-\U0001FAFF☀-➿⭐⭕‼⁉™ℹ↔-↪⌚-⏿▪-◾]")
BANNED = ["AI", "인공지능", "스마트하게", "혁신", "멋진", "!!", "ㅎㅎ", "~", "😀"]
ARROW = "→"
URL_PREFIXES = ("http://", "https://")
# 후킹(hook.*)·트래픽(flow.*) 플러그인 (DESIGN §5, §6.8)
HOOK_PLUGINS = ("hook.observe", "hook.probe")
FLOW_PLUGINS = ("flow.cleartext", "flow.tls", "flow.pinning", "flow.sensitive", "flow.session", "flow.hosts", "flow.update")
# SPEC 5절 플러그인 로스터 (병렬 개발 중 아직 등록되지 않은 플러그인은 --part 모드에서 경고만)
ROSTER = {
    "manifest.debuggable", "manifest.allow_backup", "manifest.cleartext", "manifest.nsc", "manifest.exported",
    "manifest.fileprovider", "manifest.permissions", "manifest.deeplinks", "manifest.target_sdk", "manifest.min_sdk", "apk.native_libs",
    "apk.signing_cert",
    "source.grep", "source.obfuscation", "source.sdk_inventory", "secrets.scan", "sca.osv", "net.tls_scan",
    "adb.device_info", "adb.debuggable", "adb.allow_backup", "adb.root_detection", "adb.frida_detection",
    "adb.emulator_detection", "adb.flag_secure", "adb.logcat_sensitive", "adb.prefs_plaintext", "adb.sqlite_scan",
    "adb.file_permissions", "adb.clipboard", "adb.screenshot", "adb.proxy_settings", "adb.webview_debug",
    "ios.device_info", "ios.syslog_sensitive", "ios.jailbreak_detection", "ios.screenshot", "ios.plist_ats",
    "ios.plist_url_schemes", "ios.entitlements", "ios.privacy_manifest", "ios.binary_protections",
    "ios.binary_strings", "ios.bundle_inventory", "ios.storage_scan",
} | set(HOOK_PLUGINS) | set(FLOW_PLUGINS)
# flow.* 공통 params (세션 선택·귀속 필터·1차 도메인·증적 줄 수·증적 전용)
FLOW_COMMON = {"first_party_hosts", "ignore_hosts", "min_attribution", "include_os_noise", "session", "keep", "evidence_only",
               "min_flows"}
PLUGIN_PARAM_KEYS = {
    "ios.entitlements": {"check"},
    "ios.screenshot": {"keep"},
    "source.grep": {"patterns", "exts", "mode", "fail_summary", "pass_summary", "absent_status", "absent_summary",
                    "max_hits", "exclude_dirs", "root", "max_files", "exclude_prefixes", "framework_neutral", "usage_patterns",
                    "native_patterns", "native_opaque", "script_patterns", "smali_patterns", "review_patterns", "review_summary",
                    "app_code_only", "library_review", "unknown_review", "shipped_comments", "harmless", "fail_as_review", "typed_summary",
                    "typed_shared"},
    "ios.binary_strings": {"patterns", "mode", "fail_summary", "pass_summary", "absent_status", "absent_summary", "max_hits",
                           "scope", "framework_neutral", "linked_frameworks", "review_patterns", "review_summary"},
    "manifest.target_sdk": {"min_target"},
    "manifest.min_sdk": {"min_supported"},
    "apk.native_libs": set(),
    "apk.signing_cert": set(),
    "adb.logcat_sensitive": {"patterns", "initial_lines", "keep", "evidence_only"},
    "ios.syslog_sensitive": {"patterns", "seconds", "keep", "evidence_only"},
    "ios.bundle_inventory": {"min_sdk", "file_sharing"},
    "adb.prefs_plaintext": {"patterns", "max_bytes", "max_total_bytes", "fail_as_review"},
    "adb.sqlite_scan": {"patterns", "max_bytes", "max_total_bytes", "include_wal", "fail_as_review"},
    "ios.storage_scan": {"check", "patterns", "max_bytes", "max_total_bytes", "keychain", "fail_as_review"},
    "adb.file_permissions": {"patterns", "max_bytes", "max_total_bytes"},
    "adb.clipboard": {"patterns", "keep"},
    "adb.screenshot": {"keep"},
    "adb.flag_secure": {"strict_windows", "sensitive_screens"},
    "adb.webview_debug": set(),
    "manifest.permissions": {"extra_dangerous"},
    "secrets.scan": {"root", "include_archives", "max_hits", "min_entropy", "extra_patterns"},
    "sca.osv": {"offline", "timeout"},
    "net.tls_scan": {"hosts"},
    "source.obfuscation": {"threshold", "min_sample"},
    "source.sdk_inventory": {"max_items"},
}
# hook.observe 의 items(§5.2 라우팅 힌트)는 xraygun/checks/hook.py 가 읽지 않으므로 허용하지 않는다 (지정해도 동작하지 않는 키 방지)
PLUGIN_PARAM_KEYS.update({
    "hook.observe": {"scripts", "script", "args", "fail_tags", "review_tags", "pass_tags", "fail_tags_unless", "other_status", "patterns",
                     "pattern_status", "absent_status", "min_session_seconds", "duration", "keep", "evidence_only", "fail_known_secrets", "suspend_on",
                     "summary_fail", "summary_review", "summary_pass", "absent_summary"},
    "hook.probe": {"script", "targets", "grace_seconds", "auto_load", "delay_seconds", "keep"},
    "flow.cleartext": FLOW_COMMON | {"include_websocket", "include_non_http", "allow_hosts_cleartext"},
    "flow.tls": FLOW_COMMON | {"min_version", "weak_ciphers", "require_lowered"},
    "flow.pinning": FLOW_COMMON | {"ca_trust", "require_ca_trust_known", "treat_third_party", "pin_failure_patterns"},
    "flow.sensitive": FLOW_COMMON | {"patterns", "pii_markers", "fail_on_third_party", "scan_responses", "scan_binary"},
    "flow.session": FLOW_COMMON | {"token_params", "jwt_max_age_hours", "logout_paths", "cookie_names"},
    "flow.hosts": FLOW_COMMON | {"tracker_list", "declared_domains", "consent_marker"},
    "flow.update": FLOW_COMMON | {"version_fields", "response_fields", "absent_status", "min_session_seconds"},
})
GREP_PLUGINS = ("source.grep", "ios.binary_strings")
# GREP_PLUGINS 의 정규식 목록 params 와 원소 매핑에 허용되는 키 (쉼표가 든 desc 를 따옴표 없이 쓰면 잘린 뒷부분이 다른 키가 된다)
GREP_PATTERN_KEYS = ("patterns", "usage_patterns", "review_patterns", "native_patterns")
GREP_PATTERN_FIELDS = ("regex", "desc", "flags")
# source.grep 의 patterns 원소에만 허용되는 키: 적용할 확장자, 줄이 아닌 파일 전체 검색, 호출 대상의 출처 조건
GREP_LINE_FIELDS = GREP_PATTERN_FIELDS + ("exts", "multiline", "origin", "where")
GREP_ORIGIN_FIELDS = ("weak", "guarded", "desc", "call")
# usage_patterns·review_patterns 원소에만 허용되는 키: 안전한 형태(제외), 같은 파일의 전제, 적용되는 targetSdk 상한, 적용할 확장자,
# 라이브러리 코드에서도 찾을지, 본문을 보지 못한 클래스의 호출만 셀지
GREP_USAGE_FIELDS = GREP_PATTERN_FIELDS + ("safe", "requires", "target_sdk_max", "exts", "library", "unseen_class")
GREP_MODES = ("match_is_fail", "match_is_review", "match_is_pass")
# absent_status 허용값: 일치 → 취약/확인필요 모드는 미발견 시 pass(기본)|review|fail, 일치 → 양호 모드는 review(기본)|fail
ABSENT_STATUS_BY_MODE = {
    "match_is_fail": ("pass", "review", "fail"),
    "match_is_review": ("pass", "review", "fail"),
    "match_is_pass": ("review", "fail"),
}
BINARY_SCOPES = ("all", "main")
# check 매핑에 허용되는 키 (name 또는 check 중 하나로 플러그인 지정)
CHECK_KEYS = {"name", "check", "params", "interval", "timeout"}
MIN_INTERVAL = 5
# timeout: 플러그인 1회 실행 상한(초). 하한은 models.MIN_CHECK_TIMEOUT 과 같고 상한은 저작 시에만 검사한다
MIN_TIMEOUT, MAX_TIMEOUT = 5, 3600
# 후킹·트래픽 스펙의 주기 규칙: 접두사 → (interval 하한, interval 상한, timeout 상한). 메모리 내 평가라 1회 실행은 짧고 주기적으로 재평가한다
PERIODIC_RULES: dict[str, tuple[int, int, int]] = {"hook.": (15, 30, 30), "flow.": (20, 60, 60)}
# 모든 플러그인 공통 params (엔진이 처리): support_only: true 인 행의 pass 는 보조 근거이며 단독으로 항목을 양호로 만들지 않는다
COMMON_PARAM_KEYS = frozenset({"support_only"})
# 찾은 것이 없어도 pass 를 내는 점검. 선언을 읽거나 값을 재지 않았으므로 그 pass 는 항목을 양호로 만들 수 없다 (support_only: true 를 적는다)
SEARCH_PLUGINS = GREP_PLUGINS + ("adb.prefs_plaintext", "adb.sqlite_scan", "ios.storage_scan")
# 불리언 params (YAML true|false 만 허용, "yes"·1 등 문자열·정수는 오류)
BOOL_PARAMS = {("adb.sqlite_scan", "include_wal"), ("adb.flag_secure", "strict_windows"),
               ("source.grep", "framework_neutral"), ("ios.binary_strings", "framework_neutral"),
               ("source.grep", "script_patterns"), ("source.grep", "smali_patterns"),
               ("source.grep", "native_opaque"), ("source.grep", "app_code_only"), ("source.grep", "library_review"), ("source.grep", "unknown_review"), ("source.grep", "shipped_comments"),
               ("source.grep", "typed_shared"),
               ("adb.logcat_sensitive", "evidence_only"), ("ios.syslog_sensitive", "evidence_only"), ("ios.bundle_inventory", "file_sharing")}
BOOL_PARAMS |= {("hook.observe", "evidence_only"), ("hook.observe", "fail_known_secrets"), ("hook.probe", "auto_load"), ("flow.cleartext", "include_websocket"),
                ("flow.cleartext", "include_non_http"), ("flow.tls", "require_lowered"), ("flow.pinning", "require_ca_trust_known"),
                ("flow.sensitive", "fail_on_third_party"), ("flow.sensitive", "scan_responses"), ("flow.sensitive", "scan_binary")} \
    | {(p, k) for p in FLOW_PLUGINS for k in ("include_os_noise", "evidence_only")}
# 문자열 목록 params
STR_LIST_PARAMS = {("manifest.permissions", "extra_dangerous"), ("adb.flag_secure", "sensitive_screens"), ("ios.binary_strings", "linked_frameworks")}
STR_LIST_PARAMS |= {("hook.observe", k) for k in ("scripts", "fail_tags", "review_tags", "pass_tags", "fail_tags_unless", "suspend_on")} \
    | {("hook.probe", "targets"), ("flow.cleartext", "allow_hosts_cleartext"), ("flow.sensitive", "pii_markers"),
       ("flow.pinning", "pin_failure_patterns"), ("flow.hosts", "declared_domains")} \
    | {(p, k) for p in FLOW_PLUGINS for k in ("first_party_hosts", "ignore_hosts")}
# 정수 params: (플러그인, 키) → (하한, 상한). min_flows 는 flow.* 확정 pass 에 필요한 서로 다른 요청 수
INT_PARAMS: dict[tuple[str, str], tuple[int, int]] = {
    ("hook.observe", "min_session_seconds"): (10, 3600), ("hook.observe", "duration"): (0, 86400), ("hook.observe", "keep"): (1, 200),
    ("hook.probe", "grace_seconds"): (5, 300), ("hook.probe", "delay_seconds"): (10, 3600), ("hook.probe", "keep"): (1, 200),
    ("flow.session", "jwt_max_age_hours"): (1, 8760), ("flow.update", "min_session_seconds"): (10, 3600),
    ("source.obfuscation", "min_sample"): (1, 100000), ("manifest.min_sdk", "min_supported"): (1, 100),
    ("ios.bundle_inventory", "min_sdk"): (1, 100),
} | {(p, "keep"): (1, 200) for p in FLOW_PLUGINS} | {(p, "min_flows"): (1, 1000) for p in FLOW_PLUGINS}
# 실수 params: (플러그인, 키) → (하한, 상한)
FLOAT_PARAMS: dict[tuple[str, str], tuple[float, float]] = {(p, "min_attribution"): (0.0, 1.0) for p in FLOW_PLUGINS} \
    | {("source.obfuscation", "threshold"): (0.0, 1.0)}
# 허용값 params: (플러그인, 키) → 허용값
ENUM_PARAMS: dict[tuple[str, str], tuple[str, ...]] = {
    ("hook.observe", "other_status"): ("review", "pass", "ignore"), ("hook.observe", "pattern_status"): ("fail", "review"),
    ("hook.observe", "absent_status"): ("pass", "review", "fail"), ("flow.update", "absent_status"): ("pass", "review", "fail"),
    ("flow.tls", "min_version"): ("TLSv1.2", "TLSv1.3"), ("flow.pinning", "ca_trust"): ("auto", "system", "user", "none"),
    ("flow.pinning", "treat_third_party"): ("ignore", "evidence"),
}
# 정규식 형식으로 검사하는 문자열 params (session 은 xraygun.flows.model.SESSION_PARAM_RX 를 그대로 사용)
PATTERN_PARAMS: dict[tuple[str, str], str] = {(p, "session"): SESSION_PARAM_RX for p in FLOW_PLUGINS}
# 값 자체가 정규식인 문자열 params (플러그인이 re.I 로 컴파일)
REGEX_PARAMS = {("flow.tls", "weak_ciphers"), ("flow.session", "token_params"), ("flow.session", "logout_paths"),
                ("flow.session", "cookie_names"), ("flow.update", "version_fields"), ("flow.update", "response_fields")}
# {regex, desc} 매핑 목록 params
PATTERN_LIST_PARAMS = {("hook.observe", "patterns"), ("flow.sensitive", "patterns")}
# hook.observe 요약 문구 키와 자리표시자 (xraygun/checks/hook.py 의 values 사전)
SUMMARY_KEYS = ("summary_fail", "summary_review", "summary_pass", "absent_summary")
SUMMARY_PLACEHOLDERS = frozenset({"n", "k", "u", "d", "e", "s", "tags", "apis", "scripts"})
# absent_status: pass 의 absent_summary 판단 절은 미관측을 "없음" 으로 단정할 수 없다 (기능 미수행 가능성, GAP R2-04): 이 낱말로 끝나면 오류
CATEGORICAL_ABSENT_ENDINGS = ("없음", "미사용", "미적용", "정상", "안전", "양호")
# 서술형 종결: 합니다체·하십시오체, 해요체(어절 끝의 해요·예요·어요·아요·에요·여요; 뒤에 한글이 이어지는 합성어 '제어요소' 등은 제외)
POLITE = re.compile(r"[가-힣](합니다|습니다|입니다|됩니다|세요|십시오)|[가-힣](해요|예요|어요|아요|에요|여요)(?![가-힣])")
FORBIDDEN_WORDS = re.compile(r"(?<![A-Za-z])AI(?![A-Za-z])|인공지능|스마트")
# 느낌표·물결표(전각 ！ U+FF01, ～ U+FF5E, 〜 U+301C 포함)와 → 외 화살표
FORBIDDEN_MARKS = re.compile(r"[!~←↔⇒！～〜]|->|=>")
# 항목 문장 필드와 BANNED 중 정규식 규칙(FORBIDDEN_WORDS·FORBIDDEN_MARKS·EMOJI)이 이미 다루는 표현 ('AI' 부분 문자열 대신 단어 경계 규칙 적용)
PROSE_FIELDS = ("title", "description", "howto")
BANNED_BY_RULES = frozenset({"AI", "인공지능", "스마트하게", "!!", "~", "😀"})
# 스크립트 참조 형식 (DESIGN §7.3 b): 이름 또는 builtin:이름, 프로젝트 하위 경로 custom/파일.js
SCRIPT_REF_RX = re.compile(r"^(builtin:)?[a-z][a-z0-9_]{1,63}$")
CUSTOM_REF_RX = re.compile(r"^custom/[A-Za-z0-9_.-]+\.js$")
# suspend_on: 우회(technique) 스크립트 이름 또는 fnmatch 글롭 (예: bypass_root_*)
SUSPEND_GLOB_RX = re.compile(r"^[A-Za-z0-9_*?\[\]-]{1,64}$")
TECHNIQUE_PREFIX = "bypass_"
ARGS_MAX_BYTES = 4096
TAG_PARAMS = ("fail_tags", "review_tags", "pass_tags", "fail_tags_unless")
# 내장 스크립트가 공통으로 보낼 수 있는 태그와 스크립트별 고정 태그 어휘 (DESIGN §5.6, 스크립트와 YAML 사이의 계약)
COMMON_SCRIPT_TAGS = frozenset({"sensitive", "raw", "unsupported", "undetermined"})
SCRIPT_TAGS: dict[str, frozenset[str]] = {
    "accessibility_android": frozenset({"a11y-setting", "hierarchy", "overlay-protection", "sensitive-view-not-protected", "sensitive-view-unconfirmed",
                                        "unsupported"}),
    "background_snapshot_ios": frozenset({"background", "capture-check", "cover-added", "root-hidden", "screenshot-observer"}),
    "backup_eligible_ios": frozenset({"backup-eligible", "backup-sensitive", "excluded", "icloud-kvs"}),
    "biometric_android": frozenset({"biometric", "cryptoobject", "device-credential", "invalidate-false", "invalidate-true", "no-confirmation",
                                    "no-cryptoobject", "validity-positive"}),
    "biometric_ios": frozenset({"biometry-any", "biometry-current-set", "domain-state-compared", "event-bound", "fallback-passcode",
                                "fallback-title-empty", "keychain-bound"}),
    "clipboard_android": frozenset({"clipboard", "contact-or-code", "is-sensitive-flag", "sensitive"}),
    "crypto_params_android": frozenset({"asymmetric", "broken-alg", "cipher", "ecb", "ecb-default", "insecure-random", "iv-fixed", "iv-reuse",
                                        "iv-seen", "key-multiuse", "keystore-param", "provider-explicit", "raw-key", "secure-random", "weak-hash"}),
    "crypto_params_ios": frozenset({"broken-alg", "cipher", "ecb", "iv-null", "iv-reuse", "iv-seen", "key-multiuse", "low-rounds", "weak-hash"}),
    "debugger_detection_android": frozenset({"dbg-check", "dbg-check-api", "dbg-check-fork", "dbg-check-procfs", "dbg-check-ptrace",
                                             "dbg-check-timing"}),
    "debugger_detection_ios": frozenset({"dbg-check", "dbg-check-exception-ports", "dbg-check-getppid", "dbg-check-ptrace", "dbg-check-ptrace-dlsym",
                                         "dbg-check-sysctl"}),
    "deeplink_android": frozenset({"deeplink", "parsed", "webview-redirect"}),
    "deeplink_ios": frozenset({"custom-scheme", "outgoing", "parsed", "universal-link"}),
    "emulator_detection_android": frozenset({"emu-check", "emu-check-file", "emu-check-generic", "emu-check-gl", "emu-check-package",
                                             "emu-check-prop", "emu-check-telephony"}),
    "enforced_update_android": frozenset({"in-app-update", "store-redirect"}),
    "enforced_update_ios": frozenset({"lookup", "store-redirect"}),
    "entitlement_apis_ios": frozenset({"entitlement-api", "entitlement-app-groups", "entitlement-healthkit", "entitlement-homekit",
                                       "entitlement-icloud", "entitlement-keychain-sharing", "entitlement-network-ext", "entitlement-nfc",
                                       "entitlement-push", "entitlement-signin", "entitlement-siri"}),
    "external_storage_android": frozenset({"app-specific", "external", "external-sensitive", "shared"}),
    "file_protection_ios": frozenset({"complete", "complete-unless-open", "protection-none", "until-first-auth"}),
    "hook_detection_probe_android": frozenset({"probe-callback"}),
    "hook_detection_probe_ios": frozenset({"probe-callback"}),
    "identifiers_android": frozenset({"account", "advertising-id", "hardware-id", "install-id", "lat-ignored"}),
    "identifiers_ios": frozenset({"att-status", "carrier", "device-name", "devicecheck", "idfa", "idfv", "install-id", "shared-id"}),
    "implicit_intents_android": frozenset({"explicit", "implicit", "mutable-pi", "no-permission", "sensitive-extra"}),
    "intent_results_android": frozenset({"dotdot", "path-separator", "path-traversal-sink", "result-intent"}),
    "jailbreak_detection_ios": frozenset({"frida-port-check", "jb-check", "jb-check-dlopen", "jb-check-dyld", "jb-check-file", "jb-check-fork",
                                          "jb-check-symlink", "jb-check-sysctl", "jb-check-url", "jb-check-write"}),
    "keychain_access_ios": frozenset({"always", "keychain", "keychain-bound", "not-this-device-only", "secure-enclave", "synchronizable",
                                      "this-device-only", "user-presence"}),
    "logging_android": frozenset({"log", "marker", "pii-candidate", "sensitive", "verbose", "verbose-platform"}),
    "logging_ios": frozenset({"log", "marker", "os-log", "pii-candidate", "sensitive", "verbose"}),
    "network_apis_android": frozenset({"auth-header", "cleartext", "connect", "loopback", "plain-socket", "proxy-set", "url", "weak-tls"}),
    "network_apis_ios": frozenset({"auth-header", "cleartext", "connect", "plain-tcp-80", "url", "validation-off", "weak-tls"}),
    "notifications_android": frozenset({"notification", "private-visibility", "sensitive"}),
    "pasteboard_ios": frozenset({"contact-or-code", "expires", "general", "local-only", "named", "pasteboard", "sensitive"}),
    "permissions_android": frozenset({"permission-request", "rationale", "sdk-caller"}),
    "pinning_observe_android": frozenset({"pin-config", "pin-fail", "pin-ok"}),
    "pinning_observe_ios": frozenset({"manual-pin-compare", "pin-config", "pin-fail", "pin-ok"}),
    "protected_resources_ios": frozenset({"protected-resource", "purpose-key-missing", "purpose-key-present", "sdk-caller"}),
    "random_ios": frozenset({"insecure-random", "secure-random"}),
    "root_detection_android": frozenset({"root-check", "root-check-exec", "root-check-file", "root-check-generic", "root-check-native",
                                         "root-check-package", "root-check-prop"}),
    "screen_lock_android": frozenset({"screen-lock-check"}),
    "screen_lock_ios": frozenset({"screen-lock-check"}),
    "screenshot_flags_android": frozenset({"secure-cleared", "secure-set"}),
    "sdk_data_android": frozenset({"id-number", "marker", "pii-pattern", "sdk-call"}),
    "sdk_data_ios": frozenset({"id-number", "marker", "pii-pattern", "sdk-call"}),
    "storage_writes_android": frozenset({"crypto-op", "encoding-op", "encrypted-prefs", "file-create", "plaintext", "plaintext-sensitive",
                                         "prefs-write", "sqlite-write"}),
    "storage_writes_ios": frozenset({"appgroup", "coredata", "encrypted-store", "file-write", "plaintext", "plaintext-sensitive", "realm", "sqlite",
                                     "userdefaults"}),
    "strictmode_android": frozenset({"strictmode", "strictmode-lib", "strictmode-policy"}),
    "text_fields_android": frozenset({"cache-eligible", "card-field", "input-type", "no-suggestions", "one-time-code", "password", "personal-field",
                                      "unmasked", "unmasked-toggle"}),
    "text_fields_ios": frozenset({"cache-eligible", "card-field", "one-time-code", "personal-field", "secure", "sensitive-field",
                                  "sensitive-field-cache-eligible", "sensitive-field-unmasked", "text-field", "unmask-toggle"}),
    "trust_eval_android": frozenset({"accept-all", "custom-tm", "hostname-verifier-true", "proceed", "trust-eval"}),
    "trust_eval_ios": frozenset({"accept-all", "custom-anchor", "trust-eval"}),
    "virtual_device_ios": frozenset({"vd-check", "vd-check-attest", "vd-check-bt", "vd-check-camera", "vd-check-env", "vd-check-file", "vd-check-gpu",
                                     "vd-check-nfc", "vd-check-sysctl"}),
    "webview_bridge_android": frozenset({"bridge", "message-listener"}),
    "webview_bridge_ios": frozenset({"bridge", "custom-world", "page-world", "user-script"}),
    "webview_cleanup_android": frozenset({"cleanup", "no-cleanup-at-destroy", "storage-on"}),
    "webview_debug_android": frozenset({"debug-conditional", "debug-enabled"}),
    "webview_debug_ios": frozenset({"debug-enabled", "unsupported"}),
    "webview_file_access_ios": frozenset({"broad-read-access", "deeplink-derived", "file-load", "file-url-relaxed", "js-on", "uiwebview",
                                          "universal-relaxed"}),
    "webview_settings_android": frozenset({"content-access", "content-access-combo", "content-load", "file-access", "file-access-combo", "file-load",
                                           "file-url-access", "js-on", "universal-access", "webview-setting"}),
    "webview_urlloading_android": frozenset({"unvalidated", "url-handler", "validated"}),
}


def _has_arrow(value: Any) -> bool:
    return ARROW in str(value)


def _is_str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) and v.strip() for v in value)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _platforms(it: dict) -> list[str]:
    plat = it.get("platform")
    plat = [plat] if isinstance(plat, str) else (plat or [])
    return [str(p) for p in plat]


@functools.lru_cache(maxsize=1)
def builtin_scripts() -> dict[str, Any]:
    """내장 스크립트 카탈로그 (이름 → ScriptMeta; xraygun/hooks/builtin/*.js, 프리루드 제외)."""
    return {m.name: m for m in builtin_catalog()}


def builtin_catalogue_rows() -> list[str]:
    """docs/HOOKS.md 17절 내장 스크립트 표의 행 (`스크립트 | 플랫폼 | 모드 | 연결 항목 (머리말 items) | 송신 태그`): android → ios, 이름순,
    항목은 머리말 순서, 태그는 SCRIPT_TAGS 의 정렬 목록. `--hooks-table` 로 출력하며 tests/test_checklist_patterns.py 가 문서와 대조한다."""
    metas = builtin_scripts()
    rows: list[str] = []
    for platform in ("android", "ios"):
        for name in sorted(n for n, m in metas.items() if m.platforms == [platform]):
            meta = metas[name]
            tags = ", ".join(f"`{t}`" for t in sorted(SCRIPT_TAGS.get(name, frozenset())))
            rows.append(f"| `{name}` | {platform} | {meta.mode} | {', '.join(meta.items) or '-'} | {tags} |")
    return rows


def project_script_names(scripts_dir: str | Path | None) -> set[str]:
    """--scripts-dir 의 프로젝트 후킹 스크립트 이름 (머리말 name 또는 정규화한 파일 이름, 비활성 파일 제외)."""
    return {m.name for m in scan_scripts(scripts_dir) if not getattr(m, "disabled", False)}


def classify_script_ref(ref: Any, platforms: list[str], project_scripts: set[str] | frozenset[str] = frozenset()) -> tuple[str, list[str]]:
    """스크립트 참조 → (종류, 해석된 내장 이름 목록).

    종류: builtin (내장 이름 또는 플랫폼 접미사 보완) | project (--scripts-dir 의 이름) | custom (custom/파일.js) |
    technique (bypass_*) | format (형식 오류) | unknown (카탈로그에 없음).
    """
    if not isinstance(ref, str) or not ref.strip():
        return "format", []
    text = ref.strip()
    if CUSTOM_REF_RX.match(text):
        return "custom", []
    if not SCRIPT_REF_RX.match(text):
        return "format", []
    explicit = text.startswith(BUILTIN_REF_PREFIX)
    name = text[len(BUILTIN_REF_PREFIX):] if explicit else text
    if name.startswith(TECHNIQUE_PREFIX):
        return "technique", []
    if not explicit and (name in project_scripts or any(f"{name}_{p}" in project_scripts for p in platforms)):
        return "project", []
    catalogue = builtin_scripts()
    if name in catalogue:
        return "builtin", [name]
    completed = [f"{name}_{p}" for p in platforms if f"{name}_{p}" in catalogue]
    return ("builtin", completed) if completed else ("unknown", [])


def check_grep_patterns(pre: str, name: str, key: str, value: Any, errors: list[str]) -> None:
    """GREP_PATTERN_KEYS 목록 하나: 비어 있지 않은 목록, 원소는 컴파일 가능한 정규식 문자열 또는 {regex, desc, flags?} 매핑."""
    if not value:
        errors.append(pre + f"{name}: {key} 비어 있음")
        return
    if not isinstance(value, list):
        errors.append(pre + f"{name}: {key} 는 목록이어야 함")
        return
    allowed = (GREP_USAGE_FIELDS if name == "source.grep" and key in ("usage_patterns", "review_patterns")
               else GREP_LINE_FIELDS if (name, key) == ("source.grep", "patterns") else GREP_PATTERN_FIELDS)
    for pt in value:
        if isinstance(pt, str):
            regexes = {"regex": [pt]}
        elif isinstance(pt, dict) and pt.get("regex"):
            regexes = {"regex": [str(pt["regex"])]}
            for field in ("safe", "requires"):
                if field in pt and field in allowed:
                    given = pt[field]
                    if given and (isinstance(given, str) or field == "safe" and _is_str_list(given)):
                        regexes[field] = [given] if isinstance(given, str) else given
                    else:
                        errors.append(pre + f"{name}: {key} 의 {field} 는 정규식 문자열{' 또는 그 목록' if field == 'safe' else ''}: {given!r}")
            sdk = pt.get("target_sdk_max", 1)
            if isinstance(sdk, bool) or not isinstance(sdk, int) or sdk < 1:
                errors.append(pre + f"{name}: {key} 의 target_sdk_max 는 1 이상의 정수: {sdk!r}")
            extra = sorted(str(k) for k in pt if k not in allowed)
            if extra:
                errors.append(pre + f"{name}: {key} 원소에 알 수 없는 키 {', '.join(map(repr, extra))} (허용: {', '.join(allowed)}; "
                                    f"쉼표가 든 desc 는 따옴표로 감싸기)")
            if "exts" in pt and "exts" in allowed and not (_is_str_list(pt["exts"]) and all(e.startswith(".") for e in pt["exts"])):
                errors.append(pre + f"{name}: {key} 의 exts 는 점으로 시작하는 확장자 목록: {pt['exts']!r}")
            if "multiline" in pt and pt["multiline"] is not True:
                errors.append(pre + f"{name}: {key} 의 multiline 은 true 만 허용: {pt['multiline']!r}")
            if "library" in pt and "library" in allowed and pt["library"] is not True:
                errors.append(pre + f"{name}: {key} 의 library 는 true 만 허용: {pt['library']!r}")
            if "unseen_class" in pt and "unseen_class" in allowed and (pt["unseen_class"] is not True or "(?P<cls>" not in str(pt["regex"])):
                errors.append(pre + f"{name}: {key} 의 unseen_class 는 true 만 허용하고 regex 에 (?P<cls>...) 그룹이 필요: {pt['unseen_class']!r}")
            if "origin" in pt and "origin" in allowed:
                origin = pt["origin"] if isinstance(pt["origin"], dict) else {}
                given = {k: v for k, v in origin.items() if k in GREP_ORIGIN_FIELDS and isinstance(v, str) and v.strip()}
                if len(given) != len(origin) or not {"weak", "guarded", "desc"} <= given.keys():
                    errors.append(pre + f"{name}: {key} 의 origin 은 weak·guarded·desc 와 선택 call 문자열의 매핑: {pt['origin']!r}"[:200])
                if pt.get("multiline") is not True:
                    errors.append(pre + f"{name}: {key} 의 origin 은 multiline: true 인 원소에만 지정")
                regexes.update({f"origin.{k}": [v] for k, v in given.items() if k != "desc"})
            if "where" in pt and "where" in allowed and (str(pt["where"]) not in WHERE or pt.get("multiline") is not True):
                errors.append(pre + f"{name}: {key} 의 where 는 multiline: true 인 원소에 {'|'.join(WHERE)} 중 하나로 지정: {pt['where']!r}")
            if "desc" in pt and not isinstance(pt["desc"], str):
                errors.append(pre + f"{name}: {key} 의 desc 는 문자열: {pt['desc']!r}")
            if "flags" in pt and pt["flags"] != "i":
                errors.append(pre + f"{name}: {key} 의 flags 는 i 만 허용: {pt['flags']!r}")
        else:
            errors.append(pre + f"{name}: {key} 원소는 문자열 또는 {{regex, desc, flags?}} 매핑이어야 함: {pt!r}"[:200])
            continue
        for field, sources in regexes.items():
            for rx in sources:
                try:
                    re.compile(rx, re.MULTILINE)
                except re.error as e:
                    errors.append(pre + f"{name}: {key} 의 {field} 정규식 오류 {rx!r}: {e}")


def check_grep_params(pre: str, name: str, params: dict, errors: list[str]) -> None:
    """source.grep / ios.binary_strings 의 params 검사: 정규식 목록·mode·absent_status·scope·범위 파라미터와 요약 문구 형식(CLA-11)."""
    for key in GREP_PATTERN_KEYS:
        if key == "patterns" or key in params:
            check_grep_patterns(pre, name, key, params.get(key), errors)
    mode = params.get("mode", "match_is_fail")
    if mode not in GREP_MODES:
        errors.append(pre + f"mode 값 오류 {params.get('mode')}")
        return
    absent = params.get("absent_status")
    if absent is not None and str(absent) not in ABSENT_STATUS_BY_MODE[mode]:
        errors.append(pre + f"{name}: absent_status 값 오류 {absent!r} ({mode} 에서는 {'|'.join(ABSENT_STATUS_BY_MODE[mode])})")
    if name == "ios.binary_strings" and "scope" in params and str(params["scope"]) not in BINARY_SCOPES:
        errors.append(pre + f"{name}: scope 값 오류 {params['scope']!r} ({'|'.join(BINARY_SCOPES)})")
    if "max_files" in params and (isinstance(params["max_files"], bool) or not isinstance(params["max_files"], int)
                                  or params["max_files"] < 1):
        errors.append(pre + f"{name}: max_files 는 1 이상의 정수: {params['max_files']!r}")
    if "max_hits" in params and (isinstance(params["max_hits"], bool) or not isinstance(params["max_hits"], int)
                                 or params["max_hits"] < 1):
        errors.append(pre + f"{name}: max_hits 는 1 이상의 정수: {params['max_hits']!r}")
    for key in ("exts", "exclude_dirs", "exclude_prefixes"):
        if key in params and not _is_str_list(params[key]):
            errors.append(pre + f"{name}: {key} 는 비어 있지 않은 문자열 목록이어야 함")
    if name == "source.grep":
        row_exts = effective_exts(params["exts"] if _is_str_list(params.get("exts")) else DEFAULT_EXTS)
        for key in ("patterns", "usage_patterns", "review_patterns"):
            for pt in params[key] if isinstance(params.get(key), list) else ():
                own = pt.get("exts") if isinstance(pt, dict) else None
                if _is_str_list(own) and not any(a.endswith(b) or b.endswith(a) for a in effective_exts(own) for b in row_exts):
                    errors.append(pre + f"{name}: {key} 의 exts {own!r} 는 행의 exts 밖이어서 적용되지 않음")
    # CLA-11: 요약 문구 형식 <관찰 사실> → <영향/판단>
    if mode == "match_is_pass":
        if "pass_summary" not in params:
            errors.append(pre + f"{name}: match_is_pass 모드는 pass_summary 필요 (관찰 사실만, 판단 절은 플러그인이 덧붙임)")
        elif _has_arrow(params["pass_summary"]):
            errors.append(pre + f"{name}: match_is_pass 모드의 pass_summary 에는 판단 절(→) 금지 "
                                f"(플러그인이 건수와 판단 절을 덧붙임): {params['pass_summary']!r}")
        if "absent_summary" not in params:
            errors.append(pre + f"{name}: match_is_pass 모드는 absent_summary(<관찰 사실> → <영향/판단>) 필요")
    else:
        for key in ("fail_summary", "pass_summary"):
            if key not in params:
                errors.append(pre + f"{name}: {mode} 모드는 {key}(<관찰 사실> → <영향/판단>) 필요")
            elif not _has_arrow(params[key]):
                errors.append(pre + f"{name}: {key} 에 판단 절(→) 없음: {params[key]!r}")
    if ("review_patterns" in params) != ("review_summary" in params):
        errors.append(pre + f"{name}: review_patterns 와 review_summary(<관찰 사실> → <영향/판단>)는 함께 지정")
    elif "review_summary" in params and not _has_arrow(params["review_summary"]):
        errors.append(pre + f"{name}: review_summary 에 판단 절(→) 없음: {params['review_summary']!r}")
    if params.get("app_code_only") and mode == "match_is_pass":
        errors.append(pre + f"{name}: app_code_only 는 match_is_fail·match_is_review 전용 (match_is_pass 는 항상 앱 코드만 근거로 씀)")
    if params.get("shipped_comments") and mode != "match_is_fail":
        errors.append(pre + f"{name}: shipped_comments 는 match_is_fail 전용 (다른 mode 는 주석을 취약 근거로 쓰지 않음)")
    if "typed_summary" in params and not _has_arrow(params["typed_summary"]):
        errors.append(pre + f"{name}: typed_summary 에 판단 절(→) 없음: {params['typed_summary']!r}")
    if "typed_summary" in params and mode == "match_is_pass":
        errors.append(pre + f"{name}: typed_summary 는 match_is_fail·match_is_review 전용")
    if params.get("typed_shared") and "typed_summary" not in params:
        errors.append(pre + f"{name}: typed_shared 는 typed_summary 와 함께 지정")
    for key in ("library_review", "unknown_review", "fail_as_review"):
        if params.get(key) and mode != "match_is_fail":
            errors.append(pre + f"{name}: {key} 는 match_is_fail 전용 (다른 mode 의 일치는 취약의 근거가 아님)")
    if "harmless" in params:
        if not _is_str_list(params["harmless"]) or not set(params["harmless"]) <= set(HARMLESS):
            errors.append(pre + f"{name}: harmless 값 오류 {params['harmless']!r} ({'|'.join(HARMLESS)} 의 목록)")
        if mode != "match_is_fail":
            errors.append(pre + f"{name}: harmless 는 match_is_fail 전용 (다른 mode 의 일치는 취약의 근거가 아님)")
    for key in ("origin", "where"):
        if mode != "match_is_fail" and any(isinstance(pt, dict) and key in pt for pt in params.get("patterns") or ()):
            errors.append(pre + f"{name}: {key} 를 적은 patterns 원소는 match_is_fail 전용 (다른 mode 의 일치는 취약의 근거가 아님)")
    if "absent_summary" in params and not _has_arrow(params["absent_summary"]):
        errors.append(pre + f"{name}: absent_summary 에 판단 절(→) 없음: {params['absent_summary']!r}")


def check_absence(pre: str, iid: str, name: str, params: dict, errors: list[str]) -> None:
    """찾지 못했다는 결과로 항목이 양호가 되는 행인지. absent_status 가 review·fail 이고 일치가 구현의 근거가 아닌 행은 pass 를 내지 않는다."""
    if params.get("support_only") is True or params.get("evidence_only") is True:
        return
    never = name in GREP_PLUGINS and params.get("mode") != "match_is_pass" and params.get("absent_status") in ("review", "fail")
    if name in SEARCH_PLUGINS and not never or name == "flow.hosts" and iid in TRACKING_VERDICT_ITEMS:
        errors.append(pre + f"{name}: support_only: true 필요 (미발견은 양호의 근거가 아님)")


def check_spec_fields(pre: str, name: str, spec: dict, errors: list[str]) -> None:
    """check 매핑의 키 집합과 interval·timeout 값 범위 검사."""
    unknown = sorted(k for k in spec if k not in CHECK_KEYS)
    if unknown:
        errors.append(pre + f"{name}: check 정의에 알 수 없는 키 {', '.join(unknown)} (허용: name|check, params, interval, timeout)")
    iv = spec.get("interval")
    if iv is not None and (not _is_int(iv) or iv < MIN_INTERVAL):
        errors.append(pre + f"interval 은 {MIN_INTERVAL} 이상의 정수: {iv}")
    tm = spec.get("timeout")
    if tm is not None and (not _is_int(tm) or tm < MIN_TIMEOUT or tm > MAX_TIMEOUT):
        errors.append(pre + f"{name}: timeout 은 {MIN_TIMEOUT} 이상 {MAX_TIMEOUT} 이하의 정수(초): {tm!r}")


def check_periodic(pre: str, name: str, spec: dict, errors: list[str]) -> None:
    """hook.*·flow.* 스펙의 주기 규칙: interval·timeout 필수, 접두사별 범위 (PERIODIC_RULES). 형식 오류는 check_spec_fields 가 보고한다."""
    rule = next((r for prefix, r in PERIODIC_RULES.items() if str(name).startswith(prefix)), None)
    if rule is None:
        return
    lo, hi, tmax = rule
    iv = spec.get("interval")
    if iv is None:
        errors.append(pre + f"주기 없는 {name} 스펙 → interval {lo} 이상 {hi} 이하 지정")
    elif _is_int(iv) and iv >= MIN_INTERVAL and not lo <= iv <= hi:
        errors.append(pre + f"{name}: interval 은 {lo} 이상 {hi} 이하 (현재 값: {iv})")
    tm = spec.get("timeout")
    if tm is None:
        errors.append(pre + f"{name}: timeout 지정 필요 ({tmax} 이하)")
    elif _is_int(tm) and tmax < tm <= MAX_TIMEOUT:
        errors.append(pre + f"{name}: timeout 은 {tmax} 이하 (현재 값: {tm})")


def check_pattern_list(pre: str, name: str, key: str, value: Any, errors: list[str]) -> None:
    """{regex, desc} 매핑 목록: 비어 있지 않은 목록, regex 문자열은 컴파일 가능, desc 는 문자열."""
    if not isinstance(value, list) or not value:
        errors.append(pre + f"{name}: {key} 는 {{regex, desc}} 매핑의 비어 있지 않은 목록이어야 함 (현재 값: {value!r})"[:200])
        return
    for entry in value:
        if not isinstance(entry, dict) or not isinstance(entry.get("regex"), str) or not entry["regex"].strip():
            errors.append(pre + f"{name}: {key} 원소는 {{regex, desc}} 매핑이어야 함: {entry!r}"[:200])
            continue
        extra = sorted(k for k in entry if k not in ("regex", "desc"))
        if extra:
            errors.append(pre + f"{name}: {key} 원소에 알 수 없는 키 {', '.join(extra)} (허용: regex, desc)")
        if "desc" in entry and not isinstance(entry["desc"], str):
            errors.append(pre + f"{name}: {key} 의 desc 는 문자열: {entry['desc']!r}")
        try:
            re.compile(entry["regex"])
        except re.error as e:
            errors.append(pre + f"정규식 오류 {entry['regex']!r}: {e}")


def check_typed_params(pre: str, name: str, params: dict, errors: list[str]) -> None:
    """플러그인별 params 값 형식: 불리언, 문자열 목록, 정수·실수 범위, 허용값, 형식 정규식, 정규식 문자열, {regex, desc} 목록."""
    for key, value in params.items():
        pk = (name, key)
        if (pk in BOOL_PARAMS or key in COMMON_PARAM_KEYS) and not isinstance(value, bool):
            errors.append(pre + f"{name}: {key} 는 true 또는 false (현재 값: {value!r})")
        if pk in STR_LIST_PARAMS and not _is_str_list(value):
            errors.append(pre + f"{name}: {key} 는 비어 있지 않은 문자열 목록이어야 함 (현재 값: {value!r})"[:200])
        if pk in INT_PARAMS:
            lo, hi = INT_PARAMS[pk]
            if not _is_int(value) or not lo <= value <= hi:
                errors.append(pre + f"{name}: {key} 는 {lo} 이상 {hi} 이하의 정수 (현재 값: {value!r})")
        if pk in FLOAT_PARAMS:
            flo, fhi = FLOAT_PARAMS[pk]
            if not _is_number(value) or not flo <= float(value) <= fhi:
                errors.append(pre + f"{name}: {key} 는 {flo} 이상 {fhi} 이하의 수 (현재 값: {value!r})")
        if pk in ENUM_PARAMS and (not isinstance(value, str) or value not in ENUM_PARAMS[pk]):
            errors.append(pre + f"{name}: {key} 값 오류 {value!r} ({'|'.join(ENUM_PARAMS[pk])})")
        if pk in PATTERN_PARAMS and (not isinstance(value, str) or not re.match(PATTERN_PARAMS[pk], value)):
            errors.append(pre + f"{name}: {key} 형식 오류 {value!r} (current|latest|all|unsessioned|cap-YYYYmmdd-HHMMSS|cap-demo)")
        if pk in REGEX_PARAMS:
            if not isinstance(value, str) or not value.strip():
                errors.append(pre + f"{name}: {key} 는 정규식 문자열 (현재 값: {value!r})")
            else:
                try:
                    re.compile(value, re.I)
                except re.error as e:
                    errors.append(pre + f"{name}: {key} 정규식 오류 {value!r}: {e}")
        if pk in PATTERN_LIST_PARAMS:
            check_pattern_list(pre, name, key, value, errors)
        if key == "fail_as_review" and (not isinstance(value, str) or not value.strip() or _has_arrow(value)):
            errors.append(pre + f"{name}: {key} 는 판단 절 문구 (→ 는 플러그인이 붙임, 현재 값: {value!r})")


def prose_problems(text: str) -> list[str]:
    """문장 표현 규칙 위반 설명 목록 (이모지·금지 기호·서술형 종결·금지 단어·BANNED 표현)."""
    out: list[str] = []
    if EMOJI.search(text):
        out.append("이모지 사용 금지")
    marks = sorted(set(FORBIDDEN_MARKS.findall(text)))
    if marks:
        out.append(f"금지 기호 {' '.join(marks)} (느낌표·물결표·→ 외 화살표 금지, 범위는 – 사용)")
    polite = POLITE.search(text)
    if polite:
        out.append(f"서술형 종결 {polite.group(0)!r} (명사형 종결로 작성)")
    word = FORBIDDEN_WORDS.search(text)
    if word:
        out.append(f"금지 표현 {word.group(0)!r}")
    out += [f"금지 표현 포함: {b!r}" for b in BANNED if b not in BANNED_BY_RULES and b in text]
    return out


def check_prose(pre: str, it: dict, errors: list[str]) -> None:
    """항목 문장 필드(title·description·howto)와 스펙 요약 문구·정규식 목록 desc 의 표현 규칙.

    hook.observe 의 summary_*·absent_summary 는 check_summary_text 가 자리표시자와 함께 같은 규칙으로 검사하므로 제외한다.
    """
    fields: list[tuple[str, Any]] = [(key, it.get(key)) for key in PROSE_FIELDS]
    for c in it.get("checks") or []:
        if not isinstance(c, dict) or not isinstance(c.get("params"), dict):
            continue
        name = check_name(c)
        for key, value in c["params"].items():
            if name == "hook.observe" and key in SUMMARY_KEYS:
                continue
            if key.endswith("summary") or key.startswith("summary_") or key == "fail_as_review":
                fields.append((f"{name}.{key}", value))
            elif key in GREP_PATTERN_KEYS and isinstance(value, list):
                fields += [(f"{name}.{key}.desc", p.get("desc")) for p in value if isinstance(p, dict)]
    for field_name, value in fields:
        if not isinstance(value, str):
            continue
        for problem in prose_problems(value):
            errors.append(pre + f"{field_name} 에 {problem}")


def check_summary_text(pre: str, name: str, key: str, value: Any, errors: list[str]) -> None:
    """hook.observe 요약 템플릿: <관찰 사실> → <영향/판단>, 표현 규칙, 허용 자리표시자."""
    if not isinstance(value, str) or not value.strip():
        errors.append(pre + f"{name}: {key} 는 비어 있지 않은 문자열 (<관찰 사실> → <영향/판단>)")
        return
    if not _has_arrow(value):
        errors.append(pre + f"{name}: {key} 에 판단 절(→) 없음: {value!r}")
    for problem in prose_problems(value):
        errors.append(pre + f"{name}: {key} 에 {problem}")
    try:
        fields = [f for _lit, f, _spec, _conv in string.Formatter().parse(value) if f is not None]
    except ValueError as e:
        errors.append(pre + f"{name}: {key} 중괄호 형식 오류 ({e})")
        return
    unknown = sorted({f for f in fields if f not in SUMMARY_PLACEHOLDERS})
    if unknown:
        errors.append(pre + f"{name}: {key} 에 알 수 없는 자리표시자 {', '.join('{' + f + '}' for f in unknown)} "
                            f"(허용: {', '.join(sorted(SUMMARY_PLACEHOLDERS))})")


def absent_pass_problem(summary: Any) -> str | None:
    """absent_status: pass 요약의 판단 절(마지막 → 뒤)이 단정 낱말(CATEGORICAL_ABSENT_ENDINGS)로 끝나면 그 낱말, 아니면 None.
    미관측은 점검자가 그 기능을 수행하지 않았을 가능성을 포함하므로 양호 판정문은 '수행한 기능 범위' 한정과 재평가 지시로 쓴다 (GAP R2-04)."""
    if not isinstance(summary, str) or ARROW not in summary:
        return None
    clause = summary.rsplit(ARROW, 1)[1].strip().rstrip(")）.")
    last = clause.split()[-1] if clause.split() else ""
    return last if last in CATEGORICAL_ABSENT_ENDINGS else None


def check_hook_params(pre: str, name: str, params: dict, it: dict, errors: list[str], warnings: list[str],
                      project_scripts: set[str] | frozenset[str]) -> None:
    """hook.observe / hook.probe: 스크립트 참조 해석, 플랫폼·라우팅, 태그 어휘, args, suspend_on, 요약 문구."""
    iid = str(it.get("id", "?"))
    platforms = _platforms(it)
    refs: list[str] = []
    if name == "hook.observe":
        has_list, has_single = "scripts" in params, "script" in params
        if has_list and has_single:
            errors.append(pre + f"{name}: scripts 와 script 중 하나만 지정")
        if has_single and (not isinstance(params["script"], str) or not params["script"].strip()):
            errors.append(pre + f"{name}: script 는 비어 있지 않은 문자열 (현재 값: {params['script']!r})")
        raw = params.get("scripts") if has_list else ([params["script"]] if has_single else None)
        if not raw:
            errors.append(pre + f"{name}: scripts 또는 script 필요 (내장 이름, builtin:이름 또는 custom/파일.js)")
        if _is_str_list(raw):
            refs = [r.strip() for r in raw]
    elif "script" in params:
        if isinstance(params["script"], str) and params["script"].strip():
            refs = [params["script"].strip()]
        else:
            errors.append(pre + f"{name}: script 는 비어 있지 않은 문자열 (현재 값: {params['script']!r})")
    resolved: list[str] = []
    all_builtin = bool(refs)
    for ref in refs:
        kind, names = classify_script_ref(ref, platforms, project_scripts)
        if kind != "builtin":
            all_builtin = False
        if kind == "format":
            errors.append(pre + f"{name}: 스크립트 참조 형식 오류 {ref!r} (이름, builtin:이름 또는 custom/파일.js)")
        elif kind == "technique":
            errors.append(pre + f"{name}: 우회 스크립트 {ref} 는 scripts 에 지정 불가 → 수동 적용(xraygun hooks load) 대상이며 적용 중 판정 보류, "
                                "보류할 스크립트는 suspend_on 으로 지정")
        elif kind == "unknown":
            errors.append(pre + f"{name}: 알 수 없는 내장 스크립트 {ref}")
        elif kind == "custom":
            warnings.append(pre + f"{name}: 사용자 스크립트 참조 {ref} 는 실행 시 프로젝트 hooks/ 기준으로 해석 (검증 생략)")
        for script in names:
            meta = builtin_scripts()[script]
            if not set(meta.platforms) & set(platforms):
                errors.append(pre + f"{name}: 스크립트 {script} 의 플랫폼({', '.join(meta.platforms)}) 이 항목 platform"
                                    f"({', '.join(platforms) or '-'}) 과 겹치지 않음")
            if name == "hook.probe" and meta.mode != "probe":
                errors.append(pre + f"{name}: script 는 probe 모드 스크립트여야 함 ({script} 는 {meta.mode})")
            if meta.items and iid not in meta.items:
                warnings.append(pre + f"{name}: 스크립트 {script} 머리말 items 에 {iid} 없음 → 이벤트 항목 라우팅 확인")
            if script not in resolved:
                resolved.append(script)
    if name != "hook.observe":
        return
    # 태그 어휘: 모든 참조가 내장 스크립트로 해석될 때만 검사 (사용자 스크립트의 태그는 실행 시 결정)
    tag_values = {key: params[key] for key in TAG_PARAMS if _is_str_list(params.get(key))}
    for key, tags in tag_values.items():
        for tag in tags:
            if not TAG_RX.match(tag):
                errors.append(pre + f"{name}: {key} 의 태그 형식 오류 {tag!r} (소문자·숫자·:_- 40자 이하)")
    if all_builtin and resolved:
        missing = [s for s in resolved if s not in SCRIPT_TAGS]
        if missing:
            errors.append(pre + f"{name}: 내장 스크립트 {', '.join(missing)} 의 태그 어휘 미등록 → SCRIPT_TAGS 갱신")
        vocab = set(COMMON_SCRIPT_TAGS).union(*(SCRIPT_TAGS.get(s, frozenset()) for s in resolved))
        for key, tags in tag_values.items():
            for tag in tags:
                if TAG_RX.match(tag) and tag not in vocab:
                    errors.append(pre + f"{name}: {key} 의 태그 {tag} 는 스크립트({', '.join(resolved)}) 태그 어휘에 없음")
        # 플랫폼별 태그 도달성 (GAP SEM-01): 플러그인은 스펙 scripts 로 좁힌 버퍼에서 items 힌트가 비어 있거나 항목을 포함하는 이벤트만 센다.
        # 스펙 태그 T 를 내고 머리말 items 로 이 항목에 연결된 플랫폼 P 의 내장 관측 스크립트가 scripts 에 없으면 P 에서 T 는 영구히 미관측
        # (RESILIENCE-13 이 strictmode_android·logging_ios 만 지정해 Android 상세 로그가 부재 pass 로 끝난 사례) → 경고
        wanted = {tag for tags in tag_values.values() for tag in tags}
        if wanted:
            for script, meta in sorted(builtin_scripts().items()):
                if script in resolved or iid not in (meta.items or []) or meta.mode != "observe":
                    continue
                shared = sorted(set(meta.platforms) & set(platforms))
                dead = sorted(wanted & SCRIPT_TAGS.get(script, frozenset()))
                if shared and dead:
                    warnings.append(pre + f"{name}: 태그 {', '.join(dead)} 를 내는 머리말 items 연결 스크립트 {script}({', '.join(shared)}) 가 "
                                          f"scripts 에 없음 → {', '.join(shared)} 에서 {', '.join(dead)} 미관측, scripts 에 추가")
    if "args" in params:
        args = params["args"]
        if not isinstance(args, dict):
            errors.append(pre + f"{name}: args 는 매핑 (스크립트 params 로 전달, 현재 값: {args!r})"[:200])
        else:
            try:
                size = len(json.dumps(args, ensure_ascii=False).encode("utf-8"))
            except (TypeError, ValueError) as e:
                errors.append(pre + f"{name}: args 는 JSON 직렬화 가능한 값만 허용 ({e})")
            else:
                if size > ARGS_MAX_BYTES:
                    errors.append(pre + f"{name}: args 는 {ARGS_MAX_BYTES} 바이트 이하 (현재 {size} 바이트)")
    if _is_str_list(params.get("suspend_on")):
        for entry in params["suspend_on"]:
            if not SUSPEND_GLOB_RX.match(entry):
                errors.append(pre + f"{name}: suspend_on 항목 형식 오류 {entry!r} (스크립트 이름 또는 fnmatch 글롭)")
    for key in SUMMARY_KEYS:
        if key in params:
            check_summary_text(pre, name, key, params[key], errors)
    if params.get("absent_status") == "pass":
        word = absent_pass_problem(params.get("absent_summary"))
        if word:
            errors.append(pre + f"{name}: absent_status pass 의 absent_summary 판단 절이 단정 표현({word})으로 끝남 → 미관측은 기능 미수행 "
                                "가능성 포함, '수행한 기능 범위에서 … 미확인, … 수행 후 재평가' 형태로 작성")


def check_flow_params(pre: str, name: str, params: dict, it: dict, errors: list[str]) -> None:
    """flow.*: flow.pinning 항목 제한, pin_failure_patterns 정규식, tracker_list 경로 문자열, consent_marker 시각."""
    iid = str(it.get("id", "?"))
    if name == "flow.pinning" and iid not in PIN_ITEMS:
        errors.append(pre + f"flow.pinning 은 {'/'.join(PIN_ITEMS).replace('/NETWORK-', '/')} 전용")
    if name == "flow.pinning" and _is_str_list(params.get("pin_failure_patterns")):
        for rx in params["pin_failure_patterns"]:
            try:
                re.compile(rx, re.I)
            except re.error as e:
                errors.append(pre + f"{name}: pin_failure_patterns 정규식 오류 {rx!r}: {e}")
    if name == "flow.hosts":
        if "tracker_list" in params and (not isinstance(params["tracker_list"], str) or not params["tracker_list"].strip()):
            errors.append(pre + f"{name}: tracker_list 는 추적 도메인 목록 파일 경로 문자열 (현재 값: {params['tracker_list']!r})")
        if "consent_marker" in params and (not isinstance(params["consent_marker"], str)
                                           or parse_iso(params["consent_marker"]) is None):
            errors.append(pre + f"{name}: consent_marker 는 ISO 8601 시각 문자열 (현재 값: {params['consent_marker']!r})")


def check_refs(pre: str, refs: Any, errors: list[str]) -> None:
    """UI-15: refs 는 http:// 또는 https:// 로 시작하는 URL 목록."""
    if refs is None:
        return
    if isinstance(refs, str):
        refs = [refs]
    if not isinstance(refs, list):
        errors.append(pre + f"refs 는 URL 목록이어야 함: {refs!r}"[:200])
        return
    for r in refs:
        if not isinstance(r, str) or not r.startswith(URL_PREFIXES):
            errors.append(pre + f"refs URL 은 http:// 또는 https:// 로 시작해야 함: {r!r}"[:200])


def check_mastg_owners(pre: str, mastg_ids: list[str], maswe_ids: set[str], mastg: dict, errors: list[str]) -> None:
    """CLB-01/REQ-05: 인용한 MASTG 테스트의 소속 MASWE 가 항목 maswe 와 교집합을 가져야 한다 (소속 정보 없는 테스트는 제외)."""
    for t in mastg_ids:
        info = mastg.get(t)
        if not info:
            continue
        owners = {str(w).upper() for w in (info.get("maswe") or [])}
        if owners and not (owners & maswe_ids):
            errors.append(pre + f"{t} 의 소속 MASWE({', '.join(sorted(owners))}) 가 항목 maswe({', '.join(sorted(maswe_ids)) or '-'}) 에 없음"
                                " → 소속 MASWE 를 maswe 에 추가하거나 해당 MASWE 항목으로 테스트 이동")


def check_name(c: Any) -> Any:
    return c if isinstance(c, str) else (c.get("name") or c.get("check"))


def spec_counts(items: list[dict]) -> dict[str, int]:
    """점검 스펙 집계: 전체, 주기 지정(interval), hook.*, flow.*."""
    counts = {"specs": 0, "periodic": 0, "hook": 0, "flow": 0}
    for it in items:
        checks = it.get("checks") or []
        if isinstance(checks, (str, dict)):
            checks = [checks]
        for c in checks:
            name = str(check_name(c) or "")
            counts["specs"] += 1
            counts["periodic"] += int(isinstance(c, dict) and c.get("interval") is not None)
            counts["hook"] += int(name.startswith("hook."))
            counts["flow"] += int(name.startswith("flow."))
    return counts


def validate(data: dict, *, part: bool, project_scripts: set[str] | frozenset[str] = frozenset(),
             warnings_out: list[str] | None = None) -> list[str]:
    """체크리스트 사전 → 오류 목록. 경고는 출력하고 warnings_out 이 있으면 그 목록에도 담는다.

    project_scripts: 프로젝트 후킹 스크립트 이름(--scripts-dir). 내장 카탈로그에 없는 이름 참조를 허용한다.
    """
    errors: list[str] = []
    warnings: list[str] = []
    items = data.get("items") or []
    if not items:
        return ["items 가 비어 있음"]
    ids = Counter(str(i.get("id")) for i in items)
    for iid, n in ids.items():
        if n > 1:
            errors.append(f"중복 ID: {iid}")
    maswe = maswe_index()
    mastg = mastg_index()
    seen_maswe: set[str] = set()
    seen_masvs: set[str] = set()
    seen_covers: set[str] = set()
    group_id = str((data.get("group") or {}).get("id", "")).upper() if part else None
    for it in items:
        iid = str(it.get("id", "?"))
        pre = f"{iid}: "
        if not re.fullmatch(r"(STORAGE|CRYPTO|AUTH|NETWORK|PLATFORM|CODE|RESILIENCE|PRIVACY)-\d{2}", iid):
            errors.append(pre + "ID 형식은 <CATEGORY>-NN")
        grp = str(it.get("group", iid.split("-")[0])).upper()
        if group_id and grp != group_id:
            errors.append(pre + f"group {grp} 이 조각 그룹 {group_id} 과 다름")
        for k in ("title", "description", "masvs", "platform", "severity", "method"):
            if not it.get(k):
                errors.append(pre + f"필수 필드 없음: {k}")
        masvs = str(it.get("masvs", "")).upper()
        if masvs and masvs not in ALL_MASVS:
            errors.append(pre + f"알 수 없는 MASVS 컨트롤 {masvs}")
        seen_masvs.add(masvs)
        item_maswe: set[str] = set()
        for w in it.get("maswe") or []:
            w = str(w).upper()
            if w not in maswe:
                errors.append(pre + f"알 수 없는 MASWE ID {w}")
            seen_maswe.add(w)
            item_maswe.add(w)
        item_mastg: list[str] = []
        for t in it.get("mastg") or []:
            t = str(t).upper()
            if t not in mastg:
                errors.append(pre + f"알 수 없는 MASTG 테스트 ID {t}")
            elif mastg[t]["status"] == "deprecated":
                warnings.append(pre + f"{t} 는 deprecated (대체: {', '.join(mastg[t]['covered_by']) or '-'})")
            item_mastg.append(t)
        check_mastg_owners(pre, item_mastg, item_maswe, mastg, errors)
        for m in it.get("mtop10") or []:
            if str(m).upper() not in MTOP10:
                errors.append(pre + f"알 수 없는 Mobile Top 10 ID {m}")
        if not it.get("mtop10"):
            errors.append(pre + "mtop10 매핑 없음")
        plat = it.get("platform")
        plat = [plat] if isinstance(plat, str) else (plat or [])
        if not plat or any(p not in ("android", "ios") for p in plat):
            errors.append(pre + f"platform 은 android/ios 목록이어야 함: {plat}")
        if it.get("severity") not in ("high", "medium", "low", "info"):
            errors.append(pre + f"severity 값 오류: {it.get('severity')}")
        if not isinstance(it.get("manual_list", False), bool):
            errors.append(pre + f"manual_list 값 오류: {it['manual_list']!r} (true 또는 false)")
        method = it.get("method")
        if method not in ("auto", "hybrid", "manual"):
            errors.append(pre + f"method 값 오류: {method}")
        checks = it.get("checks") or []
        if isinstance(checks, (str, dict)):
            checks = [checks]
        if method == "auto" and not checks:
            errors.append(pre + "method=auto 인데 checks 없음")
        if method == "hybrid" and not checks:
            errors.append(pre + "method=hybrid 인데 checks 없음")
        if method == "manual" and checks:
            errors.append(pre + "method=manual 인데 checks 있음 (hybrid 로 변경)")
        if method in ("hybrid", "manual") and len(str(it.get("howto", "")).strip()) < 40:
            errors.append(pre + "hybrid/manual 항목은 howto(점검 절차) 필요 (40자 이상)")
        name_counts = Counter(str(check_name(c)) for c in checks if isinstance(c, (str, dict)))
        for dup, n in name_counts.items():
            if n > 1:
                hint = "scripts 목록으로 통합" if dup == "hook.observe" else "결과가 스펙 이름으로 저장되므로 한 스펙으로 통합"
                errors.append(pre + f"중복 check 이름 {dup} → {hint}")
        for c in checks:
            name = check_name(c)
            if name not in REGISTRY:
                if part and name in ROSTER:
                    warnings.append(pre + f"플러그인 {name} 은 로스터에 있으나 아직 등록되지 않음 (병렬 개발 중)")
                else:
                    errors.append(pre + f"등록되지 않은 플러그인 {name}" + ("" if name in ROSTER else " (로스터에도 없음)"))
            spec = c if isinstance(c, dict) else {}
            params = spec.get("params") or {}
            if not isinstance(params, dict):
                errors.append(pre + f"{name}: params 는 매핑이어야 함")
                params = {}
            if isinstance(c, dict):
                allowed = PLUGIN_PARAM_KEYS.get(name)
                if allowed is not None:
                    for k in params:
                        if k not in allowed and k not in COMMON_PARAM_KEYS:
                            errors.append(pre + f"{name} 에 알 수 없는 params 키 {k}")
                if name in GREP_PLUGINS:
                    check_grep_params(pre, name, params, errors)
                check_typed_params(pre, name, params, errors)
                check_spec_fields(pre, name, c, errors)
            check_absence(pre, iid, str(name), params, errors)
            check_periodic(pre, str(name), spec, errors)
            if name in HOOK_PLUGINS:
                check_hook_params(pre, name, params, it, errors, warnings, project_scripts)
            elif name in FLOW_PLUGINS:
                check_flow_params(pre, name, params, it, errors)
        for cv in it.get("covers") or []:
            cv = str(cv).upper()
            if cv not in COVERS:
                errors.append(pre + f"알 수 없는 covers 코드 {cv}")
            seen_covers.add(cv)
        check_refs(pre, it.get("refs"), errors)
        check_prose(pre, it, errors)
    if not part:
        missing_w = sorted(set(maswe) - seen_maswe)
        if missing_w:
            errors.append(f"MASWE 미커버 {len(missing_w)}개: {', '.join(missing_w)}")
        missing_c = sorted(ALL_MASVS - seen_masvs)
        if missing_c:
            errors.append(f"MASVS 컨트롤 미커버: {', '.join(missing_c)}")
        missing_cov = [c for c in COVERS if c not in seen_covers]
        if missing_cov:
            errors.append(f"플랫폼 상세 점검 코드 미커버: {', '.join(missing_cov)}")
    else:
        cat = group_id
        in_cat = {w for w, info in maswe.items() if info["category"] == f"MASVS-{cat}"}
        missing_w = sorted(in_cat - seen_maswe)
        if missing_w:
            errors.append(f"{cat} 카테고리 MASWE 미커버: {', '.join(missing_w)}")
        n = MASVS_CONTROLS.get(cat, 0)
        missing_c = sorted({f"MASVS-{cat}-{i}" for i in range(1, n + 1)} - seen_masvs)
        if missing_c:
            errors.append(f"MASVS 컨트롤 미커버: {', '.join(missing_c)}")
    for w in warnings:
        print("[warn]", w)
    if warnings_out is not None:
        warnings_out.extend(warnings)
    return errors


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("path", nargs="?", help="검증할 체크리스트 YAML (--hooks-table 만 쓰면 생략 가능)")
    ap.add_argument("--part", action="store_true", help="조각 파일 검증 (전체 커버리지 검사 생략)")
    ap.add_argument("--hooks-table", action="store_true",
                    help="docs/HOOKS.md 17절 내장 스크립트 표(스크립트·플랫폼·모드·연결 항목·송신 태그)의 행을 출력하고 종료")
    ap.add_argument("--scripts-dir", default=None,
                    help="프로젝트 후킹 스크립트 디렉터리 (hooks/). 내장 카탈로그에 없는 스크립트 이름 참조를 이 디렉터리의 스크립트로 허용")
    args = ap.parse_args(argv)
    if args.hooks_table:
        print("\n".join(builtin_catalogue_rows()))
        return 0
    if not args.path:
        ap.error("검증할 체크리스트 경로 필요 (또는 --hooks-table)")
    data = yaml.safe_load(Path(args.path).read_text(encoding="utf-8")) or {}
    project = project_script_names(args.scripts_dir) if args.scripts_dir else set()
    errors = validate(data, part=args.part, project_scripts=project)
    items = data.get("items") or []
    print(f"항목 {len(items)}개, 자동/하이브리드 {sum(1 for i in items if i.get('method') in ('auto', 'hybrid'))}개, "
          f"수동 {sum(1 for i in items if i.get('method') == 'manual')}개, 수동 점검표 {sum(1 for i in items if i.get('manual_list') is True)}개")
    counts = spec_counts(items)
    print(f"점검 스펙 {counts['specs']}개 (주기 지정 {counts['periodic']}개, hook.* {counts['hook']}개, flow.* {counts['flow']}개), "
          f"내장 후킹 스크립트 {len(builtin_scripts())}개")
    if errors:
        for e in errors:
            print("[error]", e)
        print(f"검증 실패: 오류 {len(errors)}건")
        return 1
    print("검증 통과")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
