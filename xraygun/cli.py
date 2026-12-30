"""x-raygun 명령행 인터페이스 (argparse). 진입점: `xraygun.cli:main`.

명령 요약 (SPEC 9절)
  init / serve / start / tui / watch / set / note / run / report / items / checks / checklists / standards / pull / doctor
  devices   (연결된 기기와 준비 상태, --use 로 점검할 기기 선택. cli_devices.py)
  status / vulns [판정] / vuln <항목> / store [저장소] [표] / store --all / manual [번호 또는 항목]   (점검 결과 보기, 화면은 cli_views.py)
  values {list,add,mark,remove}   (앱에 입력한 시험 값과 민감 표시. cli_values.py)
  hooks {init,list,lint,new,run,status,attach,detach,restart,import,load,unload,probe,events,pin,unpin}   (DESIGN §6.11)
  flows {import,list,show,stats,hosts,watch,session,mark,pin,unpin}
  proxy {status,set,clear,probe,restore,addon-path,guide} / ca {hash,check,push,install,uninstall}
  dump {files,memory,dex,module,keychain}   (종류를 생략하면 최근 덤프 목록)
  ssh {add,list,test,use,remove,trust,scan}   (탈옥 iPhone 의 SSH 계정과 저장소 읽기. cli_ssh.py)
출력은 rich 표, 오류는 stderr 와 종료 코드 1. `--server` 기본값은 http://127.0.0.1:8765.
오프라인 명령(-p/--demo)은 make_hooks/make_traffic 와 adb 백엔드로 서비스를 직접 만들고, 서버 명령(--server)은 REST 를 호출한다.
무거운 모듈(엔진, 서버, 플러그인, 후킹·트래픽 패키지)은 각 명령 안에서 지연 import 한다.
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import csv
import errno
import importlib.util
import inspect
import io as textio
import json
import os
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from collections import Counter
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterable, Iterator, Sequence
from urllib.parse import quote

import httpx
import yaml
from rich import box
from rich.cells import cell_len
from rich.console import Console
from rich.table import Table
from rich.text import Text

from . import __version__, cli_devices, cli_ssh, cli_values, cli_views, known
from .checklist import Checklist, ChecklistError, builtin_checklists, load_checklist
from .config import (
    DEFAULT_HOST,
    DEFAULT_PORT,
    DEFAULT_PROJECT_FILE,
    ProjectConfig,
    bind_host,
    is_wildcard_host,
    load_project,
    url_host,
    write_project_template,
)
from .models import METHOD_KO, RAW_VALUES_WARNING, SEVERITY_KO, STATUS_KO, now_iso, single_line
from .report import (CONTROL_CHARS_RX, SECTIONS, enrich_snapshot, escape_controls, render_json, section_ids, session_markers_text,
                     transport_label)
from .standards import lookup, maswe_index

DEFAULT_SERVER = f"http://{DEFAULT_HOST}:{DEFAULT_PORT}"
DEFAULT_CHECKLIST = "mobile_masvs_ko"
LOG_LEVELS: tuple[str, ...] = ("info", "ok", "warn", "fail", "error")
MANUAL_STATUSES: tuple[str, ...] = ("pass", "fail", "review", "na", "pending")
STATUS_STYLE: dict[str, str] = {**cli_views.TONE, "fail": f"bold {cli_views.RED}"}          # 색은 취약에만. 경고와 오류는 굵은 글자로 구분한다
# 항목 이벤트를 로그 레벨로 환산 (engine._LEVEL_BY_STATUS 와 동일 규칙)
LEVEL_BY_STATUS: dict[str, str] = {
    "fail": "fail", "review": "warn", "error": "error", "pass": "ok", "pending": "info", "running": "info", "na": "info",
}
STATUS_FROM_KO: dict[str, str] = {ko: en for en, ko in STATUS_KO.items()}

# doctor 가 점검하는 외부 도구: (실행 파일, 용도, 플랫폼, 미설치 시 조치). 조치 문구는 Linux/macOS 와 Windows 설치 방법을 함께 적는다.
IOS_TOOLS_PLATFORM_NOTE = ("iOS 연결 확인과 기본 기기 정보는 도구 없이 동작 (usbmuxd 사용, Windows 포함, xraygun devices). 시스템 로그, 스크린샷, 앱 목록(idevice* 도구)은 "
                           "macOS/Linux 또는 WSL2 환경에서 수행 (libimobiledevice 공식 Windows 배포본 없음)")
LIBIMOBILEDEVICE_HINT = ("libimobiledevice 설치 후 PATH 등록 (Debian/Ubuntu: apt install libimobiledevice-utils, "
                         "macOS: brew install libimobiledevice; Windows: 공식 배포본 없음 → WSL2 의 Ubuntu 에 apt 설치 후 usbipd-win 으로 기기 연결)")
DOCTOR_TOOLS: tuple[tuple[str, str, str, str], ...] = (
    ("adb", "Android 기기 연결, 동적 점검, APK 추출", "android",
     "Android SDK Platform-Tools 설치 후 PATH 등록 (developer.android.com/tools/releases/platform-tools; "
     "Windows: platform-tools zip 압축 해제 후 adb.exe 폴더(예: C:\\platform-tools)를 PATH 에 등록)"),
    ("idevice_id", "iOS 기기 식별 (UDID 목록)", "ios", LIBIMOBILEDEVICE_HINT),
    ("ideviceinfo", "iOS 기기 정보 조회", "ios", LIBIMOBILEDEVICE_HINT),
    ("ideviceinstaller", "iOS 설치 앱 목록 조회", "ios",
     "ideviceinstaller 설치 후 PATH 등록 (Debian/Ubuntu: apt install ideviceinstaller, macOS: brew install ideviceinstaller; "
     "Windows: WSL2 에서 설치)"),
    ("idevicesyslog", "iOS 시스템 로그 수집", "ios", LIBIMOBILEDEVICE_HINT),
    ("idevicescreenshot", "iOS 스크린샷 증적 수집", "ios", LIBIMOBILEDEVICE_HINT),
    ("apktool", "APK 리소스, AndroidManifest.xml 디코딩", "android",
     "apktool 설치 후 PATH 등록 (apktool.org) - manifest.* 플러그인 입력 생성에 필요; "
     "Windows: apktool.bat 과 apktool.jar 를 같은 폴더(예: C:\\apktool)에 두고 PATH 등록, Java 11 이상 필요"),
    ("jadx", "APK Java 소스 복원", "android",
     "jadx 설치 후 PATH 등록 (github.com/skylot/jadx 릴리스) - source.* 플러그인 입력 생성에 필요; "
     "Windows: 릴리스 zip 의 bin\\jadx.bat 폴더를 PATH 등록, Java 11 이상 필요"),
    ("apksigner", "APK 서명자 지문 수집 (xraygun pull 의 artifact.json)", "android",
     "Android SDK Build-Tools 설치 후 build-tools/<버전> 을 PATH 등록 (Windows: %LOCALAPPDATA%\\Android\\Sdk\\build-tools\\<버전>); 선택 사항"),
)
ANDROGUARD_HINT = ("x-raygun 폴더에서 pip install -e '.[apk]' 또는 pip install androguard (APK 직접 분석에 필요, 선택 사항). "
                   "Windows: 동일 명령 (py -m pip install androguard)")
ANDROID_DEVICE_HINT = ("USB 디버깅 허용 후 'adb devices' 로 기기 확인, 시뮬레이션은 target.device: demo. "
                       "Windows: adb.exe 폴더를 PATH 에 등록 후 adb devices, OEM USB 드라이버(Google USB Driver) 설치 확인")
DEVICE_USER_HINT = ("adb shell pm list users 로 사용자 id 확인 후 target.extra.user 수정. "
                    "Windows: adb.exe shell pm list users (동일 절차)")
ENGINE_DEFAULTS: dict[str, Any] = {"max_parallel": 4, "device_poll": 5, "watch_inputs": True}

# 후킹·트래픽 doctor 행 (DESIGN §8.5): (구성 요소, 용도, 플랫폼 또는 "project", 미설치·미연결 시 조치). "project" 는 프로젝트 대상
# 플랫폼(프로젝트 없으면 android)으로 바뀌며, 그 행의 조치에는 Windows 절을 둔다 (tests/test_p12_cli.py 가 검사).
P12_DOCTOR_ROWS: tuple[tuple[str, str, str, str], ...] = (
    ("frida", "Frida 런타임 계측 (Python 패키지 17.x)", "project",
     "x-raygun 폴더에서 pip install -e '.[hooks]' (frida 17.x; 기기 frida-server 와 동일 버전). Windows: 동일 명령 (win_amd64 휠), Android 는 adb 서버 경유, "
     "iOS 는 iTunes/Apple Devices 의 Apple Mobile Device Support(usbmuxd) 필요"),
    ("브리지 번들", "Java/ObjC/Swift 브리지 (Frida 17, 내장 번들)", "project",
     "패키지 손상 → x-raygun 폴더에서 pip install --force-reinstall --no-deps -e . 또는 hooks.bridges_dir 지정. Windows: 동일"),
    ("frida-server (기기)", "기기 frida-server 도달성·버전 (target.device)", "project",
     "루팅 Android: frida-server-{ver}-android-{abi}.xz 를 /data/local/tmp 에 push 후 su 로 실행; 탈옥 iOS: build.frida.re 저장소의 Frida 패키지 설치. "
     "Windows: adb.exe PATH, iOS 는 Apple Mobile Device Support 서비스 실행 확인"),
    ("후킹 스크립트", "hooks/ 디렉터리 스크립트 수와 검증 결과", "project",
     "xraygun hooks lint 로 오류 확인, hooks.scripts_dir 경로 확인. Windows: 경로 구분자 \\ 허용"),
    ("mitmdump", "mitmproxy 실시간 전송 애드온·.mitm 재생 (선택)", "project",
     "pipx install --python 3.12 mitmproxy 또는 Python 3.12 이상 별도 venv 에 pip install mitmproxy (mitmproxy 12 는 Python 3.12 이상 "
     "인터프리터 필요, Burp/Caido 는 내보내기 파일 가져오기로 연동). Windows: mitmproxy.org 설치 프로그램 또는 pipx install --python 3.12 mitmproxy"),
    ("프록시 리스너", "traffic.proxy_listen 수신 여부", "project",
     "프록시 도구 실행 및 리스너 바인딩 주소 확인 ({listen}); USB 전송은 127.0.0.1 바인딩으로 충분. Windows: 방화벽 허용 규칙 확인"),
    ("기기 프록시", "전역 HTTP 프록시·adb reverse 상태", "android",
     "xraygun proxy set --usb {port} 또는 xraygun proxy set {host}:{port}. Windows: adb.exe PATH 등록"),
    ("프록시 CA 신뢰", "프록시 CA 의 기기 저장소 설치 상태 (traffic.ca_file)", "android",
     "xraygun ca check --file <CA> 후 ca install --dry-run → --confirm. Windows: CA 파일 경로 %USERPROFILE%\\.mitmproxy\\mitmproxy-ca-cert.pem"),
    ("iOS 프록시·CA 안내", "iOS 는 수동 설정", "ios",
     "xraygun proxy guide --ios 절차 수행 (Wi-Fi 수동 프록시, 프로파일 설치, 인증서 신뢰 설정 전체 신뢰)"),
    ("트래픽 수신", "POST /api/flows 활성·토큰·세션", "project",
     "traffic.enabled: true 설정 후 xraygun proxy addon-path 의 명령으로 mitmdump 실행; 공유 토큰은 traffic.ingest_token (16자 이상). "
     "Windows: mitmdump.exe 경로 PATH 등록 후 동일 명령"),
)
P12_DOCTOR_HINTS: dict[str, str] = {name: hint for name, _purpose, _platform, hint in P12_DOCTOR_ROWS}
HOOKS_PACKAGE_MISSING = "후킹 패키지(xraygun.hooks) 없음 → 설치 상태 확인 (x-raygun 폴더에서 pip install --force-reinstall --no-deps -e .)"
TRAFFIC_PACKAGE_MISSING = "트래픽 패키지(xraygun.flows) 없음 → 설치 상태 확인 (x-raygun 폴더에서 pip install --force-reinstall --no-deps -e .)"
DEVICEPROXY_MISSING = "기기 프록시 모듈(xraygun.deviceproxy) 없음 → 설치 상태 확인 (x-raygun 폴더에서 pip install --force-reinstall --no-deps -e .)"
HOOKS_DISABLED_HINT = "후킹 서비스 비활성 (hooks.enabled: false) → xraygun.yaml 의 hooks.enabled: true"
TRAFFIC_DISABLED_HINT = "트래픽 분석 비활성 (traffic.enabled: false) → xraygun.yaml 의 traffic.enabled: true"
IOS_CLI_UNSUPPORTED = "iOS 는 CLI 설정 미지원 → xraygun proxy guide --ios 로 수동 절차 확인"
# ca check --ssh (iOS 탈옥 기기 신뢰 저장소 확인, xraygun.deviceproxy_ios)
DEVICEPROXY_IOS_MISSING = "iOS 신뢰 저장소 모듈(xraygun.deviceproxy_ios) 없음 → 설치 상태 확인 (x-raygun 폴더에서 pip install --force-reinstall --no-deps -e .)"
IOS_SSH_HINT = ("탈옥 기기 SSH 확인: xraygun ca check --ssh root@<기기 IP> [--ssh-key <개인 키>] → 신뢰 저장소(TrustStore.sqlite3) 사본으로 "
                "등록·전체 신뢰 판정 (백업·파일 시스템 덤프에서 꺼낸 사본은 --db <파일>)")
SSH_OPTION_ORPHAN = "--ssh-key·--ssh-user 는 --ssh 와 함께 지정 (예: xraygun ca check --ssh root@192.168.0.20 --ssh-key <개인 키>)"
SSH_ANDROID_UNSUPPORTED = "--ssh 는 iOS(탈옥) 프로젝트 전용 → Android 는 adb 로 확인 (xraygun ca check)"
SSH_DEMO_UNSUPPORTED = "--ssh 는 시뮬레이션 프로젝트(--demo)에서 미지원 → -p 프로젝트 설정 파일 사용 (target.platform: ios)"
DB_ANDROID_UNSUPPORTED = "--db 는 iOS 신뢰 저장소(TrustStore.sqlite3) 사본 전용 → Android 는 adb 로 확인 (xraygun ca check)"
SSH_DB_CONFLICT = "--ssh 와 --db 는 함께 지정 불가 → 기기 직접 확인은 --ssh, 백업·덤프 사본 확인은 --db"
YES_ORPHAN = "--yes 는 iOS 신뢰 저장소 판정(--ssh·--db)의 세션 기록 전용 (예: xraygun ca check --db TrustStore.sqlite3 --yes)"
IOS_RECORD_SKIPPED_NONINTERACTIVE = "세션 기록 생략 (비대화형 입력, 확인 질의 불가) → --yes 로 재실행 또는 {command}"
IOS_RECORD_CONFIRM = "활성 캡처 세션에 ca_trust={trust} 기록 (iOS 신뢰 저장소 판정, 서버 {server})"
IOS_CA_AUTO_UNSUPPORTED = "iOS 는 --ca-trust auto 미지원 → 인증서 신뢰 설정(전체 신뢰) 확인 후 --ca-trust system|none 지정"
CA_FILE_UNSET = "traffic.ca_file 미설정 → --ca-trust 를 직접 지정 또는 ca_file 설정 (Burp cacert.der, Caido ca.crt)"
CA_FILE_REQUIRED = ("프록시 CA 파일 미지정 → --file 로 경로 지정 또는 traffic.ca_file 설정 "
                    "(mitmproxy 기본값은 홈 디렉터리의 .mitmproxy/mitmproxy-ca-cert.pem, Burp cacert.der, Caido ca.crt)")
TECHNIQUE_NOTE = "우회 스크립트 적용 → 우회한 보호 기능을 보는 항목은 적용하는 동안 판정 보류"
PROBE_CONFIRM = "프로브 스크립트는 런타임 보호가 있는 앱을 종료시킬 수 있음 → 관측 완료 후 실행 (계속: y)"
SESSION_LADDER: tuple[str, ...] = (
    "1) CA 미설치 상태로 캡처 → NETWORK-04",
    "2) 사용자 저장소 설치 후 캡처 → NETWORK-05(Android)",
    "3) 시스템 저장소·전체 신뢰 설치 후 캡처 → NETWORK-06",
    "4) 피닝 우회 스크립트 적용 후 캡처 → 판정 보류 상태에서 트래픽 분석(flow.sensitive/flow.session)",
)
IOS_TRUST_REMINDER = "iOS 전체 신뢰 스위치(설정 > 일반 > 정보 > 인증서 신뢰 설정)는 수동 확인 필수"
HOOK_KIND_KO: dict[str, str] = {"hello": "시작", "evidence": "증적", "finding": "판정", "verdict": "판정(항목)", "log": "로그", "file": "파일",
                                "progress": "진행", "summary": "요약"}
HOOK_STATE_KO: dict[str, str] = {"idle": "미부착", "connecting": "연결 중", "waiting": "앱 대기", "spawned": "기동 후 부착 중",
                                 "attached": "부착됨", "detached": "분리됨", "error": "오류"}
HOOK_SCRIPT_STATE_KO: dict[str, str] = {"pending": "대기", "loading": "로드 중", "loaded": "로드됨", "unloaded": "해제", "error": "오류",
                                        "destroyed": "소멸", "disabled": "비활성"}
HOOK_MODE_KO: dict[str, str] = {"observe": "관측", "probe": "프로브", "technique": "우회", "custom": "사용자"}
HOOK_ORIGIN_KO: dict[str, str] = {"builtin": "내장", "project": "프로젝트"}
FLOW_KIND_KO: dict[str, str] = {"http": "HTTP", "websocket": "WebSocket", "tls_failed": "TLS 실패", "tls_ok": "TLS 협상", "tcp": "TCP"}
FLOW_ATTR_KO: dict[str, str] = {"exact": "확정", "strong": "높음", "probable": "중간", "weak": "낮음", "excluded": "제외"}
FLOW_HOST_CLASS_KO: dict[str, str] = {"first_party": "1차", "app_static": "1차(정적)", "third_party_sdk": "제3자 SDK", "os_noise": "OS",
                                      "tracker": "추적", "ip_literal": "IP 리터럴", "unknown": "미분류"}
CA_TRUST_KO: dict[str, str] = {"system": "시스템 저장소", "user": "사용자 저장소", "none": "미설치", "unknown": "미확인"}
IMPORT_KIND_KO: dict[str, str] = {"har": "HAR 1.2", "burp_xml": "Burp 저장 항목 XML", "burp_log": "Burp 로그(실험)", "caido_json": "Caido JSON",
                                  "caido_csv": "Caido CSV", "mitm": "mitmproxy 플로우 파일", "live": "실시간"}
IMPORT_KINDS: tuple[str, ...] = ("har", "burp_xml", "burp_log", "caido_json", "caido_csv", "mitm")
HOOK_ITEM_RX = re.compile(r"^(STORAGE|CRYPTO|AUTH|NETWORK|PLATFORM|CODE|RESILIENCE|PRIVACY)-\d{2}$")
HOOK_TEMPLATES: tuple[str, ...] = ("basic", "java-method", "objc-method", "native-export")
HOOKS_RUN_DURATION = 30                     # xraygun hooks run 기본 관찰 시간(초)
HOOKS_RUN_POLL = 0.2                        # 부착 대기·관찰 중 상태 확인 주기(초)
HOOKS_RUN_STOP_TIMEOUT = 8.0                # 신호로 중단할 때 서비스 정상 종료(앱 재개·스크립트 해제·증적 기록)를 기다리는 상한(초)
MITMPROXY_DEFAULT_CA = Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem"

# status 표: 비고 열은 기본적으로 한 줄(말줄임)로 표시하고 --wide 에서만 전체를 접어 보여 준다.
# STATUS_FIXED_WIDTH 는 비고·항목 외 열(ID 13, 심각도 6, 방식 9, 상태 12, 최근 점검 14)과 7개 열의 셀 패딩(14) 합계.
STORE_ROWS = 100                            # xraygun store 가 표마다 보이는 행 수 (--full 은 전체)
STORE_PAGE = 1000                           # GET /api/stores/table, /api/stores/values 한 번에 받는 행 수
STORE_ALL_ROWS = 200                        # xraygun store --all 이 보이는 행 수 (--full 은 전체)
STORE_POLL = 0.5                            # 저장소를 읽는 동안 상태 확인 주기(초)
STATUS_NOTE_LIMIT = 120
STATUS_NOTE_LIMIT_WIDE = 400
STATUS_NOTE_MIN_WIDTH = 24
STATUS_FIXED_WIDTH = 68


class CliError(Exception):
    """사용자에게 보여줄 오류. main 이 stderr 로 출력하고 종료 코드 1 을 돌려준다.

    서버 응답 오류이면 status(HTTP 상태 코드)와 detail(서버의 detail 문자열)을 함께 담아 호출부가 사유별 안내를 덧붙일 수 있다.
    issues 는 422 응답(훅 스크립트 검증 실패 등)의 검사 결과 목록 [{level, line, message}] 이며 메시지 아래 줄에도 함께 싣는다.
    """

    def __init__(self, message: str, *, status: int | None = None, detail: str | None = None,
                 issues: list[dict[str, Any]] | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.detail = detail
        self.issues = list(issues or [])


class _HelpFormatter(argparse.HelpFormatter):
    """도움말·사용법의 머리글 'usage:' 를 한국어로 표기한다 (그 밖의 고정 문구는 _Parser 가 바꾼다)."""

    def _format_usage(self, usage, actions, groups, prefix):  # type: ignore[override]
        return super()._format_usage(usage, actions, groups, "사용법: " if prefix is None else prefix)


# argparse 가 영어로 만드는 오류 문구 → 한국어 (정규식, 순서대로 첫 일치)
ARGPARSE_ERROR_KO: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^the following arguments are required: (.*)$"), r"필수 인자 누락: \1"),
    (re.compile(r"^unrecognized arguments: (.*)$"), r"알 수 없는 인자: \1"),
    (re.compile(r"^argument (\S+): invalid choice: (.*) \(choose from (.*)\)$"), r"인자 \1: 허용되지 않는 값 \2 (가능: \3)"),
    (re.compile(r"^argument (\S+): expected one argument$"), r"인자 \1: 값 1개 필요"),
    (re.compile(r"^argument (\S+): expected at least one argument$"), r"인자 \1: 값 1개 이상 필요"),
    (re.compile(r"^argument (\S+): invalid (int|float) value: (.*)$"), r"인자 \1: \2 형식이 아닌 값 \3"),
    (re.compile(r"^argument (\S+): not allowed with argument (.*)$"), r"인자 \1: \2 와 함께 지정 불가"),
    (re.compile(r"^argument (\S+): ignored explicit argument (.*)$"), r"인자 \1: 값 지정 불가 (\2)"),
    (re.compile(r"^argument (\S+): expected at most one argument$"), r"인자 \1: 값 최대 1개"),
    (re.compile(r"^argument (\S+): (.*)$"), r"인자 \1: \2"),
    (re.compile(r"^ambiguous option: (\S+) could match (.*)$"), r"인자 \1: 모호한 축약 → 후보 \2 중 하나를 전체 이름으로 지정"),
    (re.compile(r"^can't open '(.*)': (.*)$"), r"인자 파일 열기 실패: \1 (\2)"),
)


def argparse_error_ko(message: str) -> str:
    for rx, replacement in ARGPARSE_ERROR_KO:
        if rx.match(message):
            return rx.sub(replacement, message)
    return message


class _Parser(argparse.ArgumentParser):
    """argparse 오류를 sys.exit(2) 대신 CliError 로 바꿔 종료 코드 1 로 통일하고, 도움말·오류의 영문 고정 문구(usage, positional arguments,
    options, show this help message and exit, the following arguments are required …)를 한국어로 표기한다.
    하위 명령 파서도 같은 클래스로 만들어진다 (add_subparsers 의 parser_class 기본값 = 부모 파서 클래스)."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("formatter_class", _HelpFormatter)
        kwargs["add_help"] = False
        super().__init__(*args, **kwargs)
        for attr, title in (("_positionals", "위치 인자"), ("_optionals", "옵션")):
            group = getattr(self, attr, None)
            if group is not None:
                group.title = title
        self.add_argument("-h", "--help", action="help", default=argparse.SUPPRESS, help="도움말 출력 후 종료")

    def error(self, message: str):  # type: ignore[override]
        raise CliError(f"{argparse_error_ko(message)}\n{self.format_usage().rstrip()}")


def _seconds(value: str) -> float:
    """시간(초) 값 검사. nan 과 inf 도 float 로 읽히지만 기다리는 시간으로는 쓸 수 없다."""
    try:
        seconds = float(value)
    except ValueError:
        seconds = -1.0
    if 0 <= seconds < 1e9:
        return seconds
    raise argparse.ArgumentTypeError(f"0 이상의 시간(초)이 아닌 값 {value!r}")


def _demo_platform(value: str) -> str:
    """--demo [PLATFORM] 값 검사. --demo 바로 뒤의 위치 인자(파일·이름)를 플랫폼으로 삼키는 argparse 특성을 안내한다."""
    text = str(value).strip().lower()
    if text in ("android", "ios"):
        return text
    raise argparse.ArgumentTypeError(
        f"플랫폼 값 오류 {value!r} → android | ios 만 가능. --demo 뒤의 파일·이름 인자는 플랫폼으로 해석되므로 "
        "인자를 --demo 앞에 두거나 플랫폼을 명시 (예: xraygun flows import FILE --demo / xraygun flows import --demo android FILE)")


OSERROR_KO: dict[int, str] = {errno.ENOENT: "경로 없음", errno.EACCES: "권한 없음", errno.EPERM: "권한 없음", errno.EISDIR: "디렉터리 경로",
                              errno.ENOTDIR: "상위가 디렉터리 아님", errno.EROFS: "읽기 전용 파일 시스템", errno.ENOSPC: "디스크 공간 부족",
                              errno.EEXIST: "이미 존재"}


def _oserror_ko(e: OSError) -> str:
    """OSError → 한국어 사유 (errno 라벨 + 경로). 라벨이 없는 errno 는 strerror 그대로."""
    label = OSERROR_KO.get(e.errno or 0) or (e.strerror or type(e).__name__)
    return f"{label}: {e.filename}" if e.filename else label


# --------------------------------------------------------------------------- 출력 보조

# 단말 출력: 앱·백엔드가 만든 문자열(후킹 인자, 플로우 본문·헤더, 서버 detail)의 제어 문자(C0·DEL·C1)와 양방향 서식 문자가 그대로
# 단말에 닿으면 화면 지우기·창 제목 변경·클립보드 쓰기(OSC 52)·링크 삽입(OSC 8)·줄 덮어쓰기(CR)가 가능하므로 출력 경로마다
# report.escape_controls 로 \xNN 표기로 바꾼다 (줄바꿈·탭 유지). 표 셀은 SafeTable, 한 줄 출력은 _one_line.


def _json_text(data: Any, indent: int | None = 2) -> str:
    """--json 출력: json.dumps 가 남기는 C1·DEL·양방향 서식 문자도 \\u 표기로 (JSON 값은 같고 단말에는 제어 문자가 닿지 않는다)."""
    text = json.dumps(data, ensure_ascii=False, indent=indent)
    return CONTROL_CHARS_RX.sub(lambda m: f"\\u{ord(m.group(0)):04x}", text)


def _write(text: str) -> None:
    """stdout 에 바로 쓴다. Windows 는 닫힌 파이프(| head)를 EINVAL 로 알리므로 BrokenPipeError 로 바꿔 main 이 조용히 끝내게 한다."""
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except OSError as e:
        if e.errno != errno.EINVAL:
            raise
        raise BrokenPipeError(errno.EPIPE, "stdout 파이프 닫힘") from e


EVENT_LINE_LIMIT = 2000                   # 후킹 이벤트·플로우 한 줄 출력 상한 (문자)
PAGE_CHUNK = 200                          # 화면을 나누어 출력하는 줄 수
SHORT_COLUMN, LONG_COLUMN = 20, 12        # 표에서 줄이지 않는 열의 폭, 긴 글이 든 열을 줄일 수 있는 최소 폭


class SafeTable(Table):
    """문자열 셀을 escape_controls 로 정리하는 rich Table (서버·앱 유래 값이 표 셀로 단말에 닿는 경로 차단). 탭은 rich 가 폭을 잘못 재어 뒤의 글자를 잘라 내므로 빈칸으로 바꾼다."""

    def add_row(self, *renderables: Any, **kwargs: Any) -> None:  # type: ignore[override]
        super().add_row(*(escape_controls(r).expandtabs() if isinstance(r, str) else r for r in renderables), **kwargs)


class _Console(Console):
    """rich Console: stdout 파이프 닫힘(| head)을 rich 의 SystemExit(1) 대신 BrokenPipeError 로 올려 main 이 조용히 0 으로 끝낸다."""

    def on_broken_pipe(self) -> None:  # type: ignore[override]
        self.quiet = True
        raise BrokenPipeError(errno.EPIPE, "stdout 파이프 닫힘")


def _console(stderr: bool = False) -> Console:
    stream = sys.stderr if stderr else sys.stdout
    try:
        is_tty = bool(stream.isatty())
    except (AttributeError, ValueError):
        is_tty = False
    width: int | None = None
    if not is_tty:
        try:
            width = int(os.environ.get("COLUMNS") or 160)
        except ValueError:
            width = 160
    # 단말이 아닌 출력에 FORCE_COLOR 를 쓰면 rich 가 Windows 콘솔 API 로 색을 보내 파일에는 색도 표시도 남지 않음 → ANSI 코드로 출력
    return _Console(file=stream, width=width, markup=False, emoji=False, highlight=False, soft_wrap=False, legacy_windows=None if is_tty else False)


class IO:
    """stdout/stderr 콘솔 묶음. main 호출 시점의 sys.stdout/sys.stderr 에 바인딩한다."""

    def __init__(self) -> None:
        self.out = _console(False)
        self.err = _console(True)

    def say(self, msg: str, style: str | None = None, *, soft_wrap: bool = False) -> None:
        """한 줄 출력. soft_wrap=True 는 콘솔 폭에서 줄바꿈 문자를 넣지 않는다 (복사해 쓰는 명령·경로·URL 이 든 줄: 줄이 나뉘면 붙여 넣을 때
        명령·경로가 끊기고, 긴 TMPDIR·설치 경로 뒤의 문구도 갈라짐 → 경로 줄은 모두 soft_wrap=True). 일반 문장 줄은 콘솔 폭에서 단어 단위 줄바꿈."""
        self.out.print(Text(escape_controls(msg), style=style or ""), soft_wrap=soft_wrap)

    def raw(self, text: str) -> None:
        safe = escape_controls(text)
        _write(safe if safe.endswith("\n") else safe + "\n")

    def json(self, data: Any) -> None:
        _write(_json_text(data) + "\n")

    def table(self, table: Table) -> None:
        """표 출력. 폭이 모자라면 긴 글이 든 열만 줄이고, 그래도 넘치면 긴 열을 행 아래에 적는다 (어느 열도 사라지지 않는다)."""
        sizes = [_column_size(c) for c in table.columns]
        if _fit_columns(table, sizes, self.out.width):
            return self.out.print(table)
        page = self.new_page(width=self.out.width)
        page.stacked(_plain(table.title), [(_plain(c.header), full, full > least) for c, (full, least) in zip(table.columns, sizes)],
                     [[[(s.text, s.style or "") for s in cell.render(self.out)] if isinstance(cell, Text) else [(str(cell), "")] for cell in row]
                      for row in zip(*(c.cells for c in table.columns))])
        self.page(page)
        self.say("")

    def new_page(self, args: argparse.Namespace | None = None, *, width: int | None = None) -> cli_views.Page:
        """화면 한 벌. 단말이면 그 폭에 맞추고, 파일이나 다른 명령으로 넘길 때는 COLUMNS 를 지정한 경우에만 줄을 나눈다."""
        tty = self.out.is_terminal
        server, project = getattr(args, "server", DEFAULT_SERVER), getattr(args, "project", None)
        suffix = dict.fromkeys(("status", "vulns", "vuln", "store", "manual", "run", "set"), f" --server {server}") if server != DEFAULT_SERVER else {}
        suffix["values"] = f" --server {server}"            # values 는 주소를 적지 않으면 프로젝트 파일에서 서버를 찾는다
        if project:
            suffix["dump"] = f" -p {shlex.quote(project) if os.name != 'nt' else project if ' ' not in project else chr(34) + project + chr(34)}"
        return cli_views.Page(width or (self.out.width if tty or os.environ.get("COLUMNS") else None), plain=not tty or self.out.no_color or self.out.color_system is None,
                              full=bool(getattr(args, "full", False)), suffix=suffix)

    def page(self, page: cli_views.Page) -> None:
        if page.plain:
            return self.raw(page.text)
        for start in range(0, len(page.lines), PAGE_CHUNK):         # 긴 표를 Text 하나로 만들면 rich 가 느려진다
            lines = page.lines[start:start + PAGE_CHUNK]
            text = Text(no_wrap=True, overflow="ignore")
            for line in lines:
                for part, style in line:
                    text.append(part, style or None)
                text.append("\n")
            self.out.print(text, soft_wrap=True, end="")

    # stderr 진단(오류·경고·안내)은 메시지 하나 = 물리 줄 하나 (soft wrap): 경로·주소·명령이 든 진단이 대부분이라 콘솔 폭 줄바꿈은
    # 복사한 경로·명령을 끊고 로그·grep 에서 메시지를 가른다 (설정 경고 '후킹 스크립트 디렉터리 없음: <경로> → xraygun hooks init 으로 생성').

    def error(self, msg: str) -> None:
        self.err.print(Text(f"오류: {escape_controls(msg)}", style="bold"), soft_wrap=True)

    def warn(self, msg: str) -> None:
        self.err.print(Text(escape_controls(msg)), soft_wrap=True)

    def raw_values(self) -> None:
        """값 원문이 나오는 명령의 경고 한 줄 (stderr: --json·리포트의 stdout 은 그대로)."""
        self.warn(RAW_VALUES_WARNING)

    def note(self, msg: str) -> None:
        """안내 줄을 stderr 로 (--json 출력의 stdout 을 JSON 만으로 유지할 때)."""
        self.err.print(Text(escape_controls(msg)), soft_wrap=True)


def _table(title: str | None, *columns: str, **kwargs: Any) -> Table:
    t = SafeTable(title=escape_controls(title) if title else title, box=box.SIMPLE_HEAVY, title_justify="left", pad_edge=False,
                  title_style="bold", header_style="bold", **kwargs)
    for col in columns:
        t.add_column(col, overflow="fold")
    return t


def _plain(cell: Any) -> str:
    return cell.plain if isinstance(cell, Text) else str(cell or "")


def _column_size(column: Any) -> tuple[int, int]:
    """열의 (내용 전체가 보이는 폭, 줄일 수 있는 최소 폭). 짧은 열은 줄이지 않는다. min_width 를 정한 열은 그 폭까지, 그 밖의 긴 글은 낱말이 갈라지지 않는 폭까지 줄인다."""
    lines = [line for cell in column.cells for line in _plain(cell).split("\n")]
    content, head = max(map(cell_len, lines), default=0), _plain(column.header)
    if column.max_width is not None:
        content = min(content, column.max_width)
    named = cell_len(head) if column.no_wrap else max(map(cell_len, head.split()), default=0)
    if column.min_width is not None:
        least = min(content, max(column.min_width, named))
    elif column.no_wrap or content <= SHORT_COLUMN:
        least = content
    else:
        least = max(LONG_COLUMN, min(SHORT_COLUMN, max((cell_len(word) for line in lines for word in line.split()), default=0)))
    return max(content, named), max(least, named)


def _fit_columns(table: Table, sizes: Sequence[tuple[int, int]], width: int) -> bool:
    """표의 열 폭을 정한다. rich 는 모자란 폭을 모든 열에서 똑같이 빼서 시각이나 상태처럼 짧은 열이 빈칸이 된다. 한 줄에 담을 수 없으면 False."""
    headers = [cell_len(_plain(c.header)) for c in table.columns]
    if sum(max(full, head) for (full, _), head in zip(sizes, headers)) + 3 * len(sizes) + 1 <= width:
        return True
    widths, room = [full for full, _ in sizes], width - 2 * len(sizes) - 1          # 열 사이 두 칸
    if sum(least for _, least in sizes) > room:
        return False
    while sum(widths) > room:
        k = max((k for k, (_, least) in enumerate(sizes) if widths[k] > least), key=lambda k: widths[k])
        widths[k] -= 1
    table.padding = (0, 1, 0, 0)
    for column, w in zip(table.columns, widths):
        column.width = w
    return True


def _status_text(status: str) -> Text:
    return Text(STATUS_KO.get(status, status), style=STATUS_STYLE.get(status, ""))


def _short_ts(ts: str | None) -> str:
    """ISO 8601 시각을 'MM-DD HH:MM:SS' 로 줄인다."""
    if not ts:
        return "-"
    if len(ts) >= 19 and ts[10] == "T":
        return ts[5:19].replace("T", " ")
    return ts


def _one_line(text: str | None, limit: int = 100) -> str:
    s = escape_controls(" ".join(str(text or "").split()))
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _status_note_width(console_width: int) -> int:
    """status 표 비고 열 최대 폭: 고정 열을 제외한 폭을 항목 열과 절반씩 나눈다."""
    return max(STATUS_NOTE_MIN_WIDTH, (console_width - STATUS_FIXED_WIDTH) // 2)


def _resolve_status(text: str, *, manual: bool) -> str:
    """영문 상태 코드 또는 한글 표시 문자열을 상태 코드로 변환."""
    raw = text.strip()
    status = STATUS_FROM_KO.get(raw, raw.lower())
    allowed = MANUAL_STATUSES if manual else tuple(STATUS_KO)
    if status not in allowed:
        choices = ", ".join(f"{s}({STATUS_KO[s]})" for s in allowed)
        raise CliError(f"알 수 없는 상태 값 '{text}' → 사용 가능: {choices}")
    return status


# --------------------------------------------------------------------------- 서버 바인드 보조

def _check_bind(host: str, port: int) -> None:
    """서버 기동 전에 바인드 가능 여부를 확인한다 (포트 사용 중이면 CliError). host 의 IPv6 대괄호는 떼고 바인드한다.

    uvicorn 은 바인드 실패 시 영문 오류만 남기고 종료 코드 3 으로 끝나며, TUI 안에서는 SystemExit 이 화면을 깨뜨리므로
    엔진·TUI 를 만들기 전에 같은 주소로 바인드해 본다. SO_REUSEADDR 로 TIME_WAIT 소켓은 사용 중으로 보지 않는다.
    Windows 의 SO_REUSEADDR 는 다른 프로세스가 듣고 있는 포트에도 바인드를 허용하므로 win32 에서는 SO_EXCLUSIVEADDRUSE 를 쓴다.
    """
    host = bind_host(host)              # '[::1]' → '::1' (getaddrinfo 는 대괄호 표기를 해석하지 못한다)
    try:
        infos = socket.getaddrinfo(host or None, port, type=socket.SOCK_STREAM, flags=socket.AI_PASSIVE)
    except socket.gaierror as e:
        raise CliError(f"바인드 호스트 해석 실패: {host} ({e.strerror or e}) → --host 값 확인") from e
    where = f"{url_host(host)}:{port}"
    for family, socktype, proto, _, sockaddr in infos:
        try:
            with socket.socket(family, socktype, proto) as s:
                exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
                if sys.platform == "win32" and exclusive is not None:
                    s.setsockopt(socket.SOL_SOCKET, exclusive, 1)
                else:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if family == socket.AF_INET6 and hasattr(socket, "IPV6_V6ONLY"):
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                s.bind(sockaddr)
        except OSError as e:
            if e.errno == errno.EADDRINUSE:
                raise CliError(f"포트 사용 중: {where} → --port 로 다른 포트 지정 또는 기존 x-raygun 프로세스 종료") from e
            if e.errno == errno.EACCES:
                raise CliError(f"바인드 권한 없음: {where} → 1024 이상 포트 지정") from e
            if e.errno == errno.EADDRNOTAVAIL:
                raise CliError(f"바인드 불가 주소: {host} → 이 장비의 인터페이스 주소 또는 0.0.0.0 지정") from e
            raise CliError(f"바인드 실패: {where} ({e.strerror or e})") from e


def _announce_server(cfg: ProjectConfig, io: IO) -> str:
    """대시보드 접속 주소(cfg.server_url)를 출력하고 돌려준다. 루프백(127.0.0.1, localhost, ::1)이 아닌 주소에 바인드하면 실제 수신 주소와
    함께 서버 기동 전에 노출 주의 한 줄을 stderr 로 낸다 (같은 내용을 엔진 시작 로그에도 남긴다: server.make_uvicorn_server).
    IPv6 는 접속 주소·수신 주소 모두 대괄호 표기 (http://[::1]:8765, [2001:db8::5]:8765)."""
    from .server import is_loopback_host

    url = cfg.server_url
    if is_loopback_host(cfg.host) and not is_wildcard_host(cfg.host):
        io.say(f"대시보드: {url}", style="bold", soft_wrap=True)
        io.raw_values()
        return url
    listen = cfg.listen_address
    io.say(f"대시보드: {url}" + (f" (수신 주소 {listen})" if url != f"http://{listen}" else ""), style="bold", soft_wrap=True)
    io.warn(f"주의: {listen} 바인딩 → 인증 없는 대시보드와 증적 원문이 네트워크에 노출됨, 신뢰할 수 있는 망에서만 사용")
    io.raw_values()
    return url


# --------------------------------------------------------------------------- 프로젝트/엔진 보조

def _load_cfg(args: argparse.Namespace, *, host: str | None = None, port: int | None = None) -> ProjectConfig:
    try:
        return load_project(getattr(args, "project", None), demo=getattr(args, "demo", None), host=host, port=port)
    except FileNotFoundError as e:
        raise CliError(str(e)) from e
    except (yaml.YAMLError, ValueError, TypeError) as e:
        raise CliError(f"프로젝트 설정 파일 해석 실패: {e}") from e


def _load_checklist(name_or_path: str) -> Checklist:
    try:
        return load_checklist(name_or_path)
    except ChecklistError as e:
        raise CliError(str(e)) from e
    except (OSError, yaml.YAMLError) as e:
        raise CliError(f"체크리스트 로드 실패 ({name_or_path}): {e}") from e


def _checklist_for(args: argparse.Namespace) -> Checklist:
    """items 명령용: --checklist > -p/--demo > 기본 프로젝트 파일 > 내장 기본 체크리스트."""
    name = getattr(args, "checklist", None)
    if not name:
        if getattr(args, "project", None) or getattr(args, "demo", None) or Path(DEFAULT_PROJECT_FILE).exists():
            name = _load_cfg(args).checklist
        else:
            name = DEFAULT_CHECKLIST
    return _load_checklist(name)


def _engine_options(cfg: ProjectConfig) -> dict[str, Any]:
    """xraygun.yaml 의 engine 매핑(max_parallel, device_poll, watch_inputs). 설정 모델에 engine 이 없으면 기본값."""
    eng = getattr(cfg, "engine", None)
    opts: dict[str, Any] = {}
    for key, default in ENGINE_DEFAULTS.items():
        if eng is None:
            value = default
        elif isinstance(eng, dict):
            value = eng.get(key, default)
        else:
            value = getattr(eng, key, default)
        if value is None:
            value = default
        opts[key] = bool(value) if isinstance(default, bool) else int(value)
    return opts


def _evidence_dir(cfg: ProjectConfig) -> str:
    """오프라인 명령이 쓰는 증적 디렉터리: target.evidence_dir, 없으면 엔진과 같은 규칙(state 파일 옆 evidence/, 아니면 .xraygun/evidence)."""
    if cfg.target.evidence_dir:
        return str(cfg.target.evidence_dir)
    state_path = cfg.state_path
    return str((state_path.parent / "evidence") if state_path else (Path(".xraygun") / "evidence"))


def _project_adb(cfg: ProjectConfig) -> Any:
    """프로젝트의 adb 백엔드 (target.device). 시뮬레이션 기기(device: demo)는 증적 디렉터리의 flows/demo_device.json 에 연결되어 앞선 CLI
    호출(proxy set, ca install …)과 서버 엔진이 남긴 프록시·CA 상태를 그대로 본다 (E2E-10). 실기기 Adb 는 evidence_dir 을 쓰지 않는다."""
    from .checks import make_adb

    return make_adb(cfg.target.device, evidence_dir=_evidence_dir(cfg))


def _service_factory(name: str) -> Any:
    """checks.make_hooks / checks.make_traffic (패키지가 없으면 None, 그 밖의 import 오류는 CliError)."""
    from . import checks

    try:
        return getattr(checks, name, None)
    except ImportError as e:
        raise CliError(f"서비스 팩토리 {name} 로드 실패: {e}") from e


def _make_hooks_service(cfg: ProjectConfig) -> Any:
    """hooks.enabled 일 때 HookService(또는 DemoFrida). 패키지가 없거나 비활성이면 None."""
    if not getattr(cfg.hooks, "enabled", False):
        return None
    factory = _service_factory("make_hooks")
    if factory is None:
        return None
    kwargs: dict[str, Any] = {"evidence_dir": _evidence_dir(cfg), "project_dir": cfg.base_dir}
    accepted = inspect.signature(factory).parameters
    if "markers" in accepted:
        kwargs["markers"] = list(getattr(cfg.traffic, "pii_markers", None) or [])
    if "mask_mode" in accepted:
        kwargs["mask_mode"] = cfg.traffic.mask_mode
    return factory(cfg.target, cfg.hooks, **kwargs)


def _make_traffic_service(cfg: ProjectConfig) -> Any:
    """traffic.enabled 일 때 FlowService(또는 DemoTraffic). 패키지가 없거나 비활성이면 None."""
    if not getattr(cfg.traffic, "enabled", False):
        return None
    factory = _service_factory("make_traffic")
    if factory is None:
        return None
    return factory(cfg.target, cfg.traffic, evidence_dir=_evidence_dir(cfg), project_dir=cfg.base_dir)


def _require_hooks_service(cfg: ProjectConfig) -> Any:
    if not getattr(cfg.hooks, "enabled", False):
        raise CliError(HOOKS_DISABLED_HINT)
    svc = _make_hooks_service(cfg)
    if svc is None:
        raise CliError(HOOKS_PACKAGE_MISSING)
    return svc


SERVER_PROBE_TIMEOUT = 1.5                  # 오프라인 쓰기 전 같은 프로젝트 서버 확인 (초)
SERVER_MARKER_FILE = ".server.json"         # serve/start 가 남기는 실행 중 서버 표식 {pid, url, started, evidence_dir} (_server_marker_dir)
DUPLICATE_SERVER_HINT = ("다른 프로젝트 파일·증적 디렉터리·포트 사용 또는 기존 서버 종료 "
                         "(두 서버가 같은 저장소를 함께 고쳐 쓰면 상태·플로우·후킹 증적이 뒤섞이고 표식이 덮어써진다)")


def _server_marker_dir(cfg: ProjectConfig) -> Path:
    """표식 파일 디렉터리: state_file 이 있는 디렉터리(.xraygun/), state_file 이 없으면 증적 디렉터리의 상위.

    증적 디렉터리 안에는 두지 않는다: 그 안의 파일은 서버가 GET /evidence/<상대 경로> 로 전부 제공하므로 표식(pid·주소)이 증적처럼
    내려받히고 증적 디렉터리에는 증적만 둔다는 규칙과도 어긋난다."""
    state_path = cfg.state_path
    if state_path:
        return Path(state_path).parent
    return Path(_evidence_dir(cfg)).parent


def _server_marker_path(cfg: ProjectConfig) -> Path:
    return _server_marker_dir(cfg) / SERVER_MARKER_FILE


def _write_server_marker(cfg: ProjectConfig, url: str) -> Path | None:
    """serve/start 시작 시 표식(.server.json) 기록: 오프라인 쓰기 명령과 두 번째 serve/start 가 --port 로 바꾼 주소도 찾도록. 실패는 무시."""
    path = _server_marker_path(cfg)
    doc = {"pid": os.getpid(), "url": url, "started": now_iso(), "evidence_dir": str(Path(_evidence_dir(cfg)).resolve())}
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    except OSError:
        return None
    return path


def _remove_server_marker(path: Path | None) -> None:
    """자기 pid 의 표식만 지운다: 다른 서버가 같은 위치에 새로 쓴 표식(pid 가 다름)은 보존한다 (읽기·비교·삭제)."""
    if path is None:
        return
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        doc = None
    if isinstance(doc, dict) and doc.get("pid") not in (None, os.getpid()):
        return
    try:
        path.unlink()
    except OSError:
        pass


def _refuse_duplicate_server(cfg: ProjectConfig) -> None:
    """serve/start 기동 전 단일 실행 보장: 같은 증적 디렉터리를 쓰는 서버가 응답하면 CliError.

    두 번째 서버는 첫 서버의 살아 있는 후킹 세션을 자기 버퍼로 복원하고 state.json·flows/flows.jsonl·sessions.json·hooks/<세션>/ 을
    함께 고쳐 쓰며, 표식을 자기 주소로 덮어썼다가 종료 때 지워 오프라인 쓰기 보호(D4)까지 무력화한다. 포트가 다른 서버도 표식으로 찾는다."""
    if getattr(cfg, "demo", False):
        return          # 시뮬레이션: 상태 파일 없는 일회성 작업 디렉터리(임시 디렉터리/xraygun-demo-<platform>)를 장비 전체가 공유하므로 병행 실행을 막지 않는다
    server = running_project_server(cfg)
    if server:
        raise CliError(f"실행 중인 서버 감지 ({server}, 같은 증적 디렉터리) → {DUPLICATE_SERVER_HINT}")


def _server_marker_url(cfg: ProjectConfig) -> str | None:
    """표식 파일의 url (없거나 깨졌으면 None). 서버가 비정상 종료해 남은 표식은 프로브가 응답하지 않으므로 무해하다."""
    try:
        doc = json.loads(_server_marker_path(cfg).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    url = doc.get("url") if isinstance(doc, dict) else None
    return url if isinstance(url, str) and url.startswith(("http://", "https://")) else None


def _same_dir(a: str, b: str) -> bool:
    try:
        return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))
    except (OSError, ValueError):
        return a == b


def running_project_server(cfg: ProjectConfig) -> str | None:
    """같은 증적 디렉터리를 쓰는 x-raygun 서버가 응답하면 그 주소, 아니면 None.

    후보 주소는 표식 .server.json(serve/start 가 남긴 실제 주소, `serve --port N` 처럼 설정 파일과 다른 포트 포함; 위치는 _server_marker_dir)을 먼저,
    그다음 프로젝트 설정의 server.host:port 를 본다. 오프라인 쓰기(flows import -p, hooks run)는 실행 중인 서버와 같은 저장소
    (flows/flows.jsonl·sessions.json·imports.json, hooks/<session>/)를 따로 고쳐 써서 서버가 가져온 내용을 보지 못하고 다음 저장 때
    기록을 지운다 → 호출부가 거부한다. 응답 없음·x-raygun 이 아닌 응답·다른 증적 디렉터리의 서버는 충돌이 아니므로 None."""
    local = _evidence_dir(cfg)
    if not local:
        return None
    candidates: list[str] = []
    for url in (_server_marker_url(cfg), cfg.server_url):
        if url and url not in candidates:
            candidates.append(url)
    for url in candidates:
        if _probe_project_server(url, local):
            return url
    return None


def _probe_project_server(url: str, local: str) -> bool:
    """url 의 /api/snapshot 이 x-raygun 스냅샷이고 target.evidence_dir 이 local 과 같은 디렉터리이면 True."""
    try:
        with httpx.Client(timeout=SERVER_PROBE_TIMEOUT) as client:
            r = client.get(url + "/api/snapshot")
        data = r.json() if r.status_code == 200 else None
    except (httpx.HTTPError, ValueError):
        return False
    if not isinstance(data, dict) or data.get("type") != "snapshot":
        return False
    remote = (data.get("target") or {}).get("evidence_dir")
    return isinstance(remote, str) and bool(remote) and _same_dir(remote, str(local))


def _refuse_offline_write(cfg: ProjectConfig, hint: str) -> None:
    server = running_project_server(cfg)
    if server:
        raise CliError(f"실행 중인 서버 감지 ({server}, 같은 증적 디렉터리) → {hint.format(server=server)}")


def _require_traffic_service(cfg: ProjectConfig) -> Any:
    if not getattr(cfg.traffic, "enabled", False):
        raise CliError(TRAFFIC_DISABLED_HINT)
    svc = _make_traffic_service(cfg)
    if svc is None:
        raise CliError(TRAFFIC_PACKAGE_MISSING)
    return svc


def _build_engine(cfg: ProjectConfig, *, run_on_start: bool):
    """엔진 생성: engine 옵션과 후킹·트래픽 서비스(make_hooks/make_traffic, 비활성·패키지 없음이면 None)·설정 경고를 Engine 이 받는
    인자만 골라 전달한다. 후킹 서비스는 카탈로그를 먼저 만들어 엔진의 자동 연결(_autobind_hooks)이 스크립트 목록을 볼 수 있게 한다."""
    from .dump.service import DumpService
    from .engine import Engine
    from .stores.service import StoreService

    checklist = _load_checklist(cfg.checklist)
    accepted = inspect.signature(Engine.__init__).parameters
    options = {k: v for k, v in _engine_options(cfg).items() if k in accepted}
    hooks_svc = _make_hooks_service(cfg)
    traffic_svc = _make_traffic_service(cfg)
    builder = getattr(hooks_svc, "build_catalogue", None) if hooks_svc is not None else None
    if callable(builder):
        builder()
    _connect_hook_feed(hooks_svc, traffic_svc)
    extra = {"hooks": hooks_svc, "traffic": traffic_svc, "dumps": DumpService(cfg), "stores": StoreService(cfg, hooks=hooks_svc, traffic=traffic_svc),
             "watch_stores": cfg.stores.watch, "values": known.Keeper.of(cfg), "warnings": list(getattr(cfg, "warnings", None) or [])}
    options.update({k: v for k, v in extra.items() if k in accepted})
    return Engine(checklist, cfg.target, project_name=cfg.name, state_path=cfg.state_path, run_on_start=run_on_start, **options)


def _connect_hook_feed(hooks_svc: Any, traffic_svc: Any) -> bool:
    """트래픽 서비스의 후킹 접속 조인에 후킹 서비스 메모리 버퍼 조회 함수(HookService.events)를 연결한다 → 연결 여부. 연결하지 않으면 증적
    jsonl 이어 읽기로 대체되어 반복 url·connect 관측은 count 줄이 기록될 때의 마지막 시각만 보인다."""
    connect = getattr(traffic_svc, "set_hook_events", None) if traffic_svc is not None else None
    events = getattr(hooks_svc, "events", None) if hooks_svc is not None else None
    if not callable(connect) or not callable(events):
        return False
    connect(events)
    return True


def _service_lines(engine: Any) -> list[str]:
    """serve/start 시작 출력: 후킹·트래픽 서비스 상태 한 줄씩 (서비스가 없으면 생략)."""
    lines: list[str] = []
    hooks_svc = getattr(engine, "hooks", None)
    if hooks_svc is not None:
        try:
            status = hooks_svc.status() if callable(getattr(hooks_svc, "status", None)) else {}
        except Exception:  # noqa: BLE001
            status = {}
        state = str(status.get("state") or "idle")
        state_ko = status.get("state_ko") or HOOK_STATE_KO.get(state, state)      # 서비스 라벨 우선 (사본은 state_ko 가 없을 때만)
        lines.append(f"후킹 서비스: {state_ko} ({getattr(hooks_svc, 'description', None) or '-'})")
    traffic_svc = getattr(engine, "traffic", None)
    if traffic_svc is not None:
        cfg = getattr(traffic_svc, "config", None)
        token = "설정" if getattr(cfg, "ingest_token", None) else "미설정"
        watch = getattr(cfg, "watch_dir", None) or "없음"
        try:
            sessions = len(traffic_svc.sessions()) if callable(getattr(traffic_svc, "sessions", None)) else 0
        except Exception:  # noqa: BLE001
            sessions = 0
        lines.append(f"트래픽 분석: 수신 대기 (POST /api/flows, 토큰 {token}, 세션 {sessions}, 감시 {watch})")
    return lines


# --------------------------------------------------------------------------- REST 보조

OLD_SERVER = "서버가 이 명령을 지원하지 않는 버전 → 서버를 이 버전의 'xraygun serve' 로 다시 시작"


def _request(server: str, method: str, path: str, **kwargs: Any) -> httpx.Response:
    from .client import sync_client

    try:
        with sync_client(server) as client:
            r = client.request(method, path, **kwargs)
    except httpx.HTTPError as e:
        raise CliError(f"서버 연결 실패: {server} ({e.__class__.__name__}) → 'xraygun serve' 실행 여부와 --server 값 확인") from e
    if r.status_code >= 400:
        detail: Any = r.text
        issues: list[dict[str, Any]] = []
        try:
            body = r.json()
        except ValueError:
            body = None
        if isinstance(body, dict):
            detail = body.get("detail", detail)
            issues = [i for i in (body.get("issues") or []) if isinstance(i, dict)]
        message = f"서버 응답 오류 {r.status_code}: {detail}"
        if r.status_code == 404 and detail == "Not Found" and path.startswith(("/api/stores", "/api/manual", "/api/values")):      # 이 버전의 404 는 한국어로 이유를 적는다
            message = OLD_SERVER
        if issues:
            message += "\n" + "\n".join(issue_line(i) for i in issues)
        raise CliError(message, status=r.status_code, detail=str(detail), issues=issues)
    return r


ISSUE_LEVEL_KO = {"error": "오류", "warning": "경고", "warn": "경고", "info": "참고"}


def issue_line(issue: dict[str, Any]) -> str:
    """서버 422 응답의 검사 결과 한 줄 (훅 스크립트 검증 실패): '  - {line}행 {level}: {message}' (행 정보가 없으면 행 생략)."""
    level = str(issue.get("level") or "error")
    line = issue.get("line")
    where = f"{line}행 " if isinstance(line, int) and not isinstance(line, bool) and line > 0 else ""
    return f"  - {where}{ISSUE_LEVEL_KO.get(level, level)}: {_one_line(issue.get('message'), 300)}"


def _get_json(server: str, path: str) -> Any:
    return _request(server, "GET", path).json()


def _check_server(server: str) -> dict[str, Any]:
    return _get_json(server, "/api/summary")


# --------------------------------------------------------------------------- 명령: init

def _hooks_texts() -> tuple[str | None, str | None]:
    """hooks/README.md 와 example_observe.js.disabled 본문 (후킹 패키지가 없으면 (None, None))."""
    try:
        from .hooks.scripts import EXAMPLE_SCRIPT_DISABLED, HOOKS_README
    except ImportError:
        return None, None
    return HOOKS_README, EXAMPLE_SCRIPT_DISABLED


def _init_hooks_dir(directory: Path, io: IO) -> list[str]:
    """hooks/ 디렉터리와 README.md·example_observe.js.disabled 생성 (기존 파일은 덮어쓰지 않음). 반환: 새로 만든 파일 이름."""
    readme, example = _hooks_texts()
    existed = directory.is_dir()
    try:
        directory.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        raise CliError(f"후킹 스크립트 디렉터리 생성 실패: {directory}: {e}") from e
    created: list[str] = []
    for name, text in (("README.md", readme), ("example_observe.js.disabled", example)):
        if text is None:
            continue
        target = directory / name
        if target.exists():
            io.say(f"기존 파일 유지: {name}")
            continue
        try:
            target.write_text(text, encoding="utf-8")
        except OSError as e:
            raise CliError(f"파일 생성 실패: {target}: {e}") from e
        created.append(name)
    if not existed:
        io.say(f"후킹 스크립트 디렉터리 생성: {directory} ({', '.join(created) if created else '새 파일 없음'})", soft_wrap=True)
    elif created:
        io.say(f"후킹 스크립트 디렉터리 확인: {directory} (새 파일 {', '.join(created)})", soft_wrap=True)
    else:
        io.say(f"후킹 스크립트 디렉터리 확인: {directory} (기존 파일 유지, 새 파일 없음)", soft_wrap=True)
    if readme is None:
        io.warn(f"{HOOKS_PACKAGE_MISSING} → README.md·예제 스크립트 생략")
    return created


def cmd_init(args: argparse.Namespace, io: IO) -> int:
    out = Path(args.output)
    parent = out.parent
    if str(parent) not in ("", ".") and not parent.exists():
        try:
            parent.mkdir(parents=True, exist_ok=True)
        except OSError as e:
            raise CliError(f"상위 디렉터리 생성 실패: {parent} ({_oserror_ko(e)}) → 디렉터리 생성 후 재시도") from e
        io.say(f"상위 디렉터리 생성: {parent}", soft_wrap=True)
    try:
        path = write_project_template(args.output, args.name)
    except FileExistsError as e:
        raise CliError(str(e)) from e
    except OSError as e:
        raise CliError(f"설정 파일 생성 실패: {out} ({_oserror_ko(e)})") from e
    io.say(f"프로젝트 설정 템플릿 생성: {path}", soft_wrap=True)
    _init_hooks_dir(Path(path).parent / "hooks", io)
    io.say("다음 단계: target 의 package, device, apk/manifest/source_dir 값을 편집한 뒤 'xraygun serve' 또는 'xraygun start' 실행")
    return 0


# --------------------------------------------------------------------------- 명령: serve / start / tui

def _print_config_warnings(cfg: ProjectConfig, io: IO) -> None:
    """load_project 가 모은 시작 경고를 serve/start/run 전에 stderr 로 출력한다."""
    for warning in getattr(cfg, "warnings", None) or []:
        io.warn(f"설정 경고: {warning}")


def _read_saved_state(engine: Any, io: IO) -> None:
    """서버와 TUI 를 띄우기 전에 상태 파일을 읽고 트래픽 기록 파일을 읽을 수 있는지 본다: 읽지 못하면 한 줄 오류로 끝내고, 복원하지 못한 판정은 로그와
    함께 표준 오류에도 알린다."""
    from .savefile import StateFileError

    store = getattr(engine.traffic, "store", None)
    try:
        notes = engine.read_state()
        if store is not None:
            store.check_files()
    except StateFileError as e:
        raise CliError(str(e)) from e
    for note in notes:
        io.warn(f"경고: {note}")


def cmd_serve(args: argparse.Namespace, io: IO) -> int:
    cfg = _load_cfg(args, host=args.host, port=args.port)
    _check_bind(cfg.host, cfg.port)
    _refuse_duplicate_server(cfg)
    _print_config_warnings(cfg, io)
    engine = _build_engine(cfg, run_on_start=cfg.run_on_start and not args.no_run_on_start)
    _read_saved_state(engine, io)
    from .server import create_app, make_uvicorn_server

    app = create_app(engine)
    server = make_uvicorn_server(app, cfg.host, cfg.port)
    url = _announce_server(cfg, io)
    io.say(f"프로젝트: {cfg.name} / 체크리스트: {engine.checklist.name} ({len(engine.items)}개 항목)")
    io.say(f"대상: {cfg.target.platform} {cfg.target.package or '-'} / 백엔드: {engine.backend_description()}")
    for line in _service_lines(engine):
        io.say(line, soft_wrap=True)
    io.say("종료: Ctrl-C")
    marker = _write_server_marker(cfg, url)
    try:
        with _sigterm_as_exit():
            server.run()
    except KeyboardInterrupt:
        pass
    finally:
        _remove_server_marker(marker)
        _print_stop_errors(engine, io)
    return 0


def _print_stop_errors(engine: Any, io: IO) -> None:
    """종료 중의 오류(재개하지 못한 앱 안내 등)는 대시보드·TUI 가 닫힌 뒤에 나온다 → 표준 오류로 알린다."""
    for msg in engine.stop_errors:
        io.warn(msg)


SIGTERM_EXIT_CODE = 128 + int(signal.SIGTERM)   # SIGTERM 으로 끝난 serve/start 의 종료 코드 (143)


def _raise_sigterm_exit(signum: int, frame: Any) -> None:
    signal.signal(signum, signal.SIG_IGN)               # 정리 중에 다시 받은 SIGTERM 은 엔진 종료(앱 재개, 상태 저장)를 끊지 않는다
    raise SystemExit(128 + int(signum))


@contextlib.contextmanager
def _sigterm_as_exit() -> Iterator[None]:
    """serve·start 실행 중 SIGTERM(kill, systemd·docker stop, 시험의 terminate())을 SystemExit(143)로 바꾼다. uvicorn 은 정상 종료를 마친 뒤
    받은 신호를 원래 처리기로 다시 보내는데, 기본 처리기(SIG_DFL)면 프로세스가 finally(서버 표식 삭제)를 거치지 않고 끝나 .server.json 이
    남았다 (FINAL-FIX-1 잔여 1). start 에서는 내장 서버 작업(XraygunApp._serve_guard)이 이 SystemExit 를 받아 TUI 를 종료 코드 143 으로 닫는다.
    주 스레드가 아니거나 신호를 바꿀 수 없는 환경에서는 아무것도 하지 않는다."""
    try:
        previous = signal.signal(signal.SIGTERM, _raise_sigterm_exit)
    except (ValueError, OSError, AttributeError):
        yield
        return
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, previous)


def _import_tui():
    try:
        from .tui import XraygunApp
    except ImportError as e:
        raise CliError(f"TUI 모듈(xraygun.tui)을 사용할 수 없음: {e}") from e
    return XraygunApp


def cmd_start(args: argparse.Namespace, io: IO) -> int:
    cfg = _load_cfg(args, host=args.host, port=args.port)
    _check_bind(cfg.host, cfg.port)
    _refuse_duplicate_server(cfg)
    _print_config_warnings(cfg, io)
    engine = _build_engine(cfg, run_on_start=cfg.run_on_start and not args.no_run_on_start)
    _read_saved_state(engine, io)
    from .client import InProcessClient
    from .server import create_app, make_uvicorn_server

    XraygunApp = _import_tui()
    app = create_app(engine, manage_lifecycle=False)
    server = make_uvicorn_server(app, cfg.host, cfg.port)
    url = _announce_server(cfg, io)
    for line in _service_lines(engine):
        io.say(line, soft_wrap=True)
    marker = _write_server_marker(cfg, url)
    tui_app = XraygunApp(InProcessClient(engine), engine=engine, server=server, dashboard_url=url)
    try:
        with _sigterm_as_exit():
            tui_app.run()
    finally:
        _remove_server_marker(marker)
        _print_stop_errors(engine, io)
    return SIGTERM_EXIT_CODE if getattr(tui_app, "return_code", None) == SIGTERM_EXIT_CODE else 0


def cmd_tui(args: argparse.Namespace, io: IO) -> int:
    from .client import WsClient

    XraygunApp = _import_tui()
    _check_server(args.server)
    XraygunApp(WsClient(args.server)).run()
    return 0


# --------------------------------------------------------------------------- 명령: watch

def format_event(event: dict[str, Any], min_level: str = "info") -> str | None:
    """이벤트 1건을 한 줄 문자열로. 레벨이 min_level 미만이면 None."""
    threshold = LOG_LEVELS.index(min_level) if min_level in LOG_LEVELS else 0

    def allowed(level: str) -> bool:
        return (LOG_LEVELS.index(level) if level in LOG_LEVELS else 0) >= threshold

    kind = event.get("type")
    if kind == "snapshot":
        if not allowed("info"):
            return None
        s = event.get("summary") or {}
        c = s.get("counts") or {}
        return (f"{event.get('ts', '')} {'INFO':<5} {'-':<14} 스냅샷 수신: {event.get('project', '')} / "
                f"항목 {s.get('total', 0)}개 / 진행률 {s.get('progress', 0.0) * 100:.0f}% / "
                f"취약 {c.get('fail', 0)} 확인필요 {c.get('review', 0)} 양호 {c.get('pass', 0)} 미점검 {c.get('pending', 0)}")
    if kind == "item":
        it = event.get("item") or {}
        st = it.get("state") or {}
        status = "running" if it.get("running") else st.get("status", "pending")
        level = LEVEL_BY_STATUS.get(status, "info")
        if not allowed(level):
            return None
        # 시각: 이벤트 시각 > 상태 갱신 시각(running 전환은 상태를 갱신하지 않으므로 제외) > 현재 시각. 빈 시각으로 시작하는 줄은 내지 않는다.
        ts = event.get("ts") or (st.get("updated_at") if status != "running" else None) or now_iso()
        return (f"{ts} {level.upper():<5} {it.get('id', '-'):<14} "
                f"{STATUS_KO.get(status, status):<4} {_one_line(st.get('note'), 200)}")
    if kind == "log":
        lg = event.get("log") or {}
        level = str(lg.get("level") or "info")
        if not allowed(level):
            return None
        category = lg.get("category")
        prefix = f"[{category}] " if category else ""
        return f"{lg.get('ts', '')} {level.upper():<5} {(lg.get('item') or '-'):<14} {prefix}{_one_line(lg.get('msg'), 300)}"
    if kind == "hook":
        if not allowed("info"):
            return None
        ts = event.get("ts") or now_iso()
        return f"{ts} {'INFO':<5} {'-':<14} [hook] {hook_status_line(event.get('hook') or {})}"
    if kind == "hook_events":
        if not allowed("info"):
            return None
        ts = event.get("ts") or now_iso()
        lines = [f"{ts} {'INFO':<5} {'-':<14} [hook] {hook_event_line(ev)}" for ev in (event.get("events") or []) if isinstance(ev, dict)]
        return "\n".join(lines) if lines else None
    if kind == "flows":
        if not allowed("info"):
            return None
        ts = event.get("ts") or now_iso()
        stats = event.get("stats") or {}
        added = [row for row in (event.get("added") or []) if isinstance(row, dict)]
        active = stats.get("active_session") or {}
        session = active.get("id") if isinstance(active, dict) else (active or "-")
        head = (f"{ts} {'INFO':<5} {'-':<14} [flow] 트래픽 수신 {len(added)}건 / 누적 {stats.get('flows', 0)} / 호스트 {stats.get('hosts', 0)} / "
                f"TLS 실패 {stats.get('tls_failed', 0)} / 평문 {stats.get('cleartext', 0)} / 민감 {stats.get('sensitive', 0)} / 세션 {session or '-'}")
        lines = [head] + [f"{ts} {'INFO':<5} {'-':<14} [flow] {flow_row_line(row)}" for row in added]
        if stats.get("warning"):
            lines.append(f"{ts} {'WARN':<5} {'-':<14} [flow] {stats['warning']}")
        return "\n".join(lines)
    return None


def _clock(ts: Any) -> str:
    """epoch 초(밀리초 허용)·ISO 문자열 → 'hh:mm:ss' (없으면 '--:--:--')."""
    if ts is None or ts == "":
        return "--:--:--"
    if isinstance(ts, (int, float)) and not isinstance(ts, bool):
        value = float(ts)
        if value > 1e11:                       # 밀리초 epoch (후킹 이벤트 ts)
            value /= 1000.0
        try:
            return datetime.fromtimestamp(value).astimezone().strftime("%H:%M:%S")
        except (OverflowError, OSError, ValueError):
            return "--:--:--"
    text = str(ts)
    if len(text) >= 19 and text[10] == "T":
        return text[11:19]
    try:
        return _clock(float(text))
    except ValueError:
        return text[:8] if text else "--:--:--"


def hook_status_line(status: dict[str, Any]) -> str:
    """후킹 상태 한 줄 (hooks status / watch 의 hook 이벤트): 상태·기기·frida 버전·스크립트·관찰·우회."""
    state = str(status.get("state") or "idle")
    state_ko = status.get("state_ko") or HOOK_STATE_KO.get(state, state)
    detail = status.get("detail") or status.get("message") or "-"
    device = status.get("device") or {}
    frida = status.get("frida") or {}
    counts = status.get("counts") or {}
    scripts = status.get("scripts") or []
    loaded = sum(1 for s in scripts if isinstance(s, dict) and s.get("state") == "loaded")
    observed = sum(int(counts.get(k) or 0) for k in ("evidence", "finding", "verdict", "log", "file", "progress"))
    match = frida.get("version_match")
    match_ko = "일치" if match is True else ("불일치" if match is False else "미확인")
    bypass = status.get("bypass_active") or []
    return (f"상태 {state_ko} ({detail}) / 기기 {device.get('id') or '-'} {device.get('os') or ''} / "
            f"frida 호스트 {frida.get('host') or '-'} 기기 {frida.get('server') or '-'} ({match_ko}) / "
            f"스크립트 {len(scripts)} (로드됨 {loaded}) / 관찰 {observed}건 / 우회 {', '.join(bypass) if bypass else '없음'}").strip()


def hook_event_line(ev: dict[str, Any]) -> str:
    """후킹 이벤트 한 줄: [hh:mm:ss] {script} {kind_ko} {api}({args}) [{tags}] → {items}. 앱이 만든 값(인자·API·이름·경로)의
    줄바꿈은 공백으로 접고 제어 문자는 escape_controls 로 바꾼다 (--follow 의 print 경로 포함: 가짜 줄·단말 제어 차단)."""
    return _one_line(_hook_event_text(ev), EVENT_LINE_LIMIT)


def _hook_event_text(ev: dict[str, Any]) -> str:
    kind = str(ev.get("kind") or "")
    kind_ko = HOOK_KIND_KO.get(kind, kind)
    when = _clock(ev.get("ts"))
    script = ev.get("script") or "-"
    if kind == "summary":
        return f"[{when}] {script} {kind_ko} 누락 {ev.get('dropped', 0)}건"
    if kind in ("verdict", "finding"):
        body = f"{ev.get('status') or '-'} {_one_line(ev.get('summary'), 160)}"
        target = ev.get("item") or ", ".join(ev.get("items") or []) or "-"
        return f"[{when}] {script} {kind_ko} {body} → {target}"
    if kind == "log":
        return f"[{when}] {script} {kind_ko} {ev.get('level') or 'info'}: {_one_line(ev.get('msg'), 200)}"
    if kind == "file":
        return f"[{when}] {script} {kind_ko} {ev.get('name') or '-'} ({ev.get('mime') or '-'}) → {ev.get('path') or '-'}"
    if kind == "progress":
        extra = ev.get("extra") or {}
        phase = extra.get("phase") if isinstance(extra, dict) else None
        return f"[{when}] {script} {kind_ko} {phase or _one_line(json.dumps(extra, ensure_ascii=False), 120)}"
    if kind == "hello":
        return f"[{when}] {script} {kind_ko} frida {((ev.get('extra') or {}).get('fridaVersion') if isinstance(ev.get('extra'), dict) else None) or ''}".rstrip()
    args = ", ".join(str(a) for a in (ev.get("args") or []))
    tags = ", ".join(str(t) for t in (ev.get("tags") or []))
    items = ", ".join(str(i) for i in (ev.get("items") or [])) or "-"
    count = int(ev.get("count") or 1)
    suffix = f" x{count}" if count > 1 else ""
    return f"[{when}] {script} {kind_ko} {ev.get('api') or '-'}({_one_line(args, 120)}) [{tags}] → {items}{suffix}"


def flow_row_line(row: dict[str, Any]) -> str:
    """플로우 요약 한 줄: [hh:mm:ss] {kind_ko} {METHOD} {url} → {status} (귀속={level})."""
    kind = str(row.get("kind") or "http")
    kind_ko = FLOW_KIND_KO.get(kind, kind)
    when = _clock(row.get("ts"))
    scheme = row.get("scheme") or ("https" if row.get("tls_version") else "http")
    host = row.get("host") or "-"
    port = row.get("port")
    default_port = 443 if scheme == "https" else 80
    netloc = f"{host}:{port}" if port and int(port) != default_port else host
    url = f"{scheme}://{netloc}{row.get('path') or ''}" if kind in ("http", "websocket") else f"{host}:{port or '-'}"
    method = row.get("method") or "-"
    status = row.get("status")
    status_text = str(status) if status is not None else ("실패" if row.get("tls_failed") else "-")
    attr = FLOW_ATTR_KO.get(str(row.get("attr") or ""), str(row.get("attr") or "-"))
    flags = ", ".join(str(t) for t in (row.get("tags") or []))
    return _one_line(f"[{when}] {kind_ko} {method} {url} → {status_text} (귀속={attr})" + (f" [{flags}]" if flags else ""), EVENT_LINE_LIMIT)


async def _watch(server: str, min_level: str, timeout: float | None) -> None:
    from .client import WsClient

    client = WsClient(server)

    async def consume() -> None:
        async for ev in client.events():
            line = format_event(ev, min_level)
            if line:
                _write(escape_controls(line) + "\n")

    try:
        if timeout:
            try:
                await asyncio.wait_for(consume(), timeout)
            except asyncio.TimeoutError:
                return
        else:
            await consume()
    finally:
        await client.close()


def cmd_watch(args: argparse.Namespace, io: IO) -> int:
    import websockets

    io.raw_values()
    try:
        asyncio.run(_watch(args.server, args.level, args.timeout))
    except KeyboardInterrupt:
        io.warn("모니터링 종료 (사용자 중단)")
        return 0
    except BrokenPipeError:
        raise                                       # stdout 파이프 닫힘 (| head) → main 이 조용히 종료
    except websockets.exceptions.ConnectionClosed:
        io.warn("서버 연결 종료")
        return 0
    except (OSError, websockets.exceptions.WebSocketException) as e:
        raise CliError(f"서버 연결 실패: {args.server} ({e.__class__.__name__}: {e}) → 'xraygun serve' 실행 여부와 --server 값 확인") from e
    return 0


# --------------------------------------------------------------------------- 명령: status

def _kpi_line(summary: dict[str, Any]) -> str:
    """결과 항목의 수. 수동 점검표의 항목은 섞지 않고 뒤에 따로 적는다."""
    shown, listed = summary.get("results") or summary, summary.get("manual_list") or {}
    c, done, applicable = shown.get("counts") or {}, shown.get("done", 0), shown.get("applicable", 0)
    return (f"진행률 {done / applicable * 100 if applicable else 0:.0f}% ({done}/{applicable}) | "
            f"양호 {c.get('pass', 0)} | 취약 {c.get('fail', 0)} (상 {summary.get('fail_high', 0)}) | "
            f"확인필요 {c.get('review', 0)} | 미점검 {c.get('pending', 0)} | 점검중 {c.get('running', 0)} | "
            f"해당없음 {c.get('na', 0)} | 오류 {c.get('error', 0)}"
            + (f" | 수동 점검표 {listed['total']}개 중 {listed['left']}개 남음" if listed.get("total") else ""))


def _filter_items(items: list[dict[str, Any]], *, group: str | None = None, status: str | None = None,
                  platform: str | None = None) -> list[dict[str, Any]]:
    out = items
    if group:
        wanted = {g.strip().upper() for g in group.split(",") if g.strip()}
        out = [it for it in out if str(it.get("group", "")).upper() in wanted]
    if status:
        out = [it for it in out if (it.get("state") or {}).get("status") == status]
    if platform:
        out = [it for it in out if platform in (it.get("platform") or [])]
    return out


def cmd_status(args: argparse.Namespace, io: IO) -> int:
    """점검 결과 요약. --group, --status, --wide 는 항목을 한 줄씩 적은 표."""
    snap = _get_json(args.server, "/api/snapshot")
    _check_groups(snap["checklist"], args.group)
    if args.json:
        io.json({**snap, "items": _filter_items(snap["items"], group=args.group, status=_resolve_status(args.status, manual=False) if args.status else None)})
        io.raw_values()
        return 0
    if args.group or args.status or args.wide:
        return _status_table(args, io, snap)
    _need_findings(snap["items"][:1], "lane")
    page = io.new_page(args)
    cli_views.status(page, snap, _stores_if_any(args.server))
    io.page(page)
    return 0


def _need_findings(items: Iterable[dict[str, Any]], key: str) -> None:
    """근거를 정리해 보내지 않는 이전 버전 서버이면 오류. 그대로 그리면 근거를 찾지 못한 항목처럼 보인다."""
    if any(key not in it for it in items):
        raise CliError(OLD_SERVER)


def _status_table(args: argparse.Namespace, io: IO, snap: dict[str, Any]) -> int:
    status = _resolve_status(args.status, manual=False) if args.status else None
    t = snap.get("target") or {}
    io.say(f"프로젝트: {snap.get('project', '')} / 체크리스트: {snap['checklist']['name']} (v{snap['checklist']['version']})", style="bold")
    io.say(f"대상: {t.get('platform', '-')} {t.get('package') or '-'} / 백엔드: {snap.get('backend') or '-'} / "
           f"서버: {args.server} / 시각: {snap.get('ts', '')}")
    io.say(_kpi_line(snap.get("summary") or {}))
    items = _filter_items(snap.get("items", []), group=args.group, status=status)
    if not items:
        io.say("표시할 항목 없음 (필터 조건 확인)")
        return 0
    parts = [(f"{g.get('title', g['id'])} ({g['id']})", [it for it in items if it.get("group") == g["id"] and not cli_views.listed(it)]) for g in snap["checklist"]["groups"]]
    for title, gi in [*parts, ("수동 점검표 (도구가 판단할 수 없어 직접 확인할 항목)", [it for it in items if cli_views.listed(it)])]:
        if not gi:
            continue
        table = _table(title, "ID", "항목", "심각도", "방식", "상태", "최근 점검", "비고")
        table.columns[0].no_wrap = True
        table.columns[4].no_wrap = True
        table.columns[5].no_wrap = True
        if not args.wide:
            # 비고는 한 줄로 말줄임해 행이 여러 줄로 접히지 않게 한다 (전체 내용은 --wide 또는 상세 화면)
            note_col = table.columns[6]
            note_col.no_wrap = True
            note_col.overflow = "ellipsis"
            note_col.max_width = _status_note_width(io.out.width)
            note_col.min_width = LONG_COLUMN
        for it in gi:
            st = it.get("state") or {}
            now = st.get("status", "pending")
            status_cell = _status_text(now)
            if it.get("running") and now != "running":
                status_cell.append(" (점검중)", style="dim")
            if st.get("locked"):
                status_cell.append(" (고정)", style="dim")
            table.add_row(it["id"], it.get("title", ""), SEVERITY_KO.get(it.get("severity"), it.get("severity", "")),
                          METHOD_KO.get(it.get("method"), it.get("method", "")), status_cell,
                          _short_ts(st.get("updated_at")),
                          _one_line(st.get("note"), STATUS_NOTE_LIMIT_WIDE if args.wide else STATUS_NOTE_LIMIT))
        io.table(table)
    io.say(f"항목 {len(items)}개 표시" + (f" (그룹 {args.group})" if args.group else "")
           + (f" (상태 {STATUS_KO.get(status, status)})" if status else ""))
    return 0


# --------------------------------------------------------------------------- 명령: vulns / vuln

def _whole_top(item: dict[str, Any]) -> dict[str, Any] | None:
    """목록의 대표 값은 서버가 120자로 줄여 보낸다 → 같은 근거 줄에서 전체 값을 다시 찾는다."""
    from . import findings

    top = item.get("top")
    if not top:
        return None
    rows = findings.rows(item, item.get("state") or {})
    row = next((r for r in rows if r["exposed"] == top["exposed"] and r["name"].startswith(top["name"]) and top["value"] in r["value"]), None)
    return {**top, "value": row["value"], "spans": row["spans"]} if row else top


VULNS_KEYS = ("id", "group", "title", "headline", "risk", "severity", "suspect", "finding_count", "exposed_count", "top")


def _check_groups(checklist: dict[str, Any], wanted: str | None) -> None:
    """--group 에 없는 분류가 있으면 오류. 그대로 두면 잘못 적은 분류가 '취약 0건' 으로 보인다."""
    groups = {str(g["id"]).upper(): g for g in checklist["groups"]}
    wrong = [g.strip() for g in (wanted or "").split(",") if g.strip() and g.strip().upper() not in groups]
    if wrong or wanted is not None and not wanted.strip(", "):
        raise CliError(f"없는 분류: {', '.join(wrong) or '(빈 값)'} → 쓸 수 있는 분류: " + ", ".join(f"{k}({cli_views.area(g)})" for k, g in groups.items()))


def cmd_vulns(args: argparse.Namespace, io: IO) -> int:
    wanted = "all" if args.status.strip().lower() in ("all", "전체") else _resolve_status(args.status, manual=False)
    snap = _get_json(args.server, "/api/snapshot")
    _need_findings(snap["items"], "lane")
    _check_groups(snap["checklist"], args.group)
    items = cli_views.ordered(_filter_items(snap.get("items", []), group=args.group))
    items = [{**it, "top": _whole_top(it)} for it in items if wanted == "all" or cli_views.status_of(it) == wanted]
    if args.json:                                           # 수동 점검표의 항목도 모두 싣고 lane 으로 구분한다
        io.json({"status": wanted, "count": len(items), "items": [
            {**{k: it.get(k) for k in VULNS_KEYS}, "status": cli_views.status_of(it), "locked": bool((it.get("state") or {}).get("locked")),
             "note": (it.get("state") or {}).get("note") or "", "lane": it.get("lane")} for it in items]})
    else:
        page = io.new_page(args)
        cli_views.vulns(page, snap, items, wanted)
        io.page(page)
    if any(it["top"] for it in items):
        io.raw_values()
    return 0


def _get_item(server: str, item_id: str) -> dict[str, Any]:
    """GET /api/items/{id}. 없는 번호이면 쓸 수 있는 번호를 함께 알린다."""
    item_id = item_id.strip().upper()
    try:
        if item_id.strip("."):                              # 빈 번호와 점만 있는 번호는 다른 주소가 된다
            return _get_json(server, f"/api/items/{quote(item_id, safe='')}")
    except CliError as e:
        if e.status != 404:
            raise
    ids = [str(it["id"]) for it in _get_json(server, "/api/items")]
    near = [i for i in ids if i.rpartition("-")[0] == item_id.partition("-")[0]]
    raise CliError(f"없는 항목: {item_id or '(빈 번호)'} → " + (f"쓸 수 있는 번호: {near[0]}부터 {near[-1]}" if near else "'xraygun vulns all' 로 번호 확인"))


def cmd_vuln(args: argparse.Namespace, io: IO) -> int:
    item = _get_item(args.server, args.item)
    _need_findings([item], "findings")
    if args.json:
        io.json(item)
        io.raw_values()
        return 0
    refs = [ref["path"] for r in item.get("findings") or [] if (ref := r.get("ref")) and ref.get("tab") == "stores"]
    stores = (_stores_if_any(args.server) or {}).get("stores") or [] if refs else []
    store = next((s["id"] for path in refs for s in stores for f in s["files"] if f["path"] == path), "" if stores else None)
    page = io.new_page(args)
    cli_views.vuln(page, item, cli_views.area({"id": item.get("group"), "title": item.get("group_title")}), store)
    io.page(page)
    if item.get("findings"):
        io.raw_values()
    return 0


# --------------------------------------------------------------------------- 명령: store / manual

def _stores_if_any(server: str) -> dict[str, Any] | None:
    """저장소 목록. 저장소 기능이 없는 서버이면 None (다른 화면은 저장소 없이 그린다)."""
    try:
        return _get_json(server, "/api/stores")
    except CliError as e:
        if e.status is None:
            raise
        return None


def _read_stores(server: str, io: IO, *, again: bool) -> dict[str, Any]:
    """저장소 목록. 아직 읽지 않았거나 다시 읽으라고 하면 읽기를 시작하고 끝날 때까지 기다린다."""
    data = _get_json(server, "/api/stores")
    first = after = data["rev"]
    if again or data["state"] == "idle":
        asked = _request(server, "POST", "/api/stores/refresh").json()
        first = asked["rev"]
        after = first + (1 if asked["state"] == "reading" else 2)          # 읽기를 시작할 때와 끝낼 때 한 번씩 오른다
        io.note("저장소 읽는 중")
    told = time.monotonic()
    while data["state"] == "reading" or data["rev"] < after:
        time.sleep(STORE_POLL)
        data = _get_json(server, "/api/stores")
        if data["rev"] < first or data["state"] == "idle":  # 처음 상태로 돌아감: 기다리던 읽기는 끝나지 않는다
            raise CliError("저장소 읽기가 끝나기 전에 멈춤 (서버가 다시 시작됨 또는 변경 확인을 끔) → 명령을 다시 실행")
        done = data.get("progress") or {}
        if done.get("total") and time.monotonic() - told > 2:
            told = time.monotonic()
            io.note(f"저장소 읽는 중: 파일 {done['done']}/{done['total']}")
    return data


def _pick_store(data: dict[str, Any], name: str) -> dict[str, Any]:
    """저장소 하나: 짧은 이름(prefs)이나 화면에 보이는 이름(SharedPreferences). 이름은 앞부분만 적어도 된다."""
    wanted, stores = name.strip().lower(), data["stores"]
    tests: tuple[Callable[[dict[str, Any]], bool], ...] = (
        lambda s: wanted in (s["id"], s["name"].lower()), lambda s: wanted in re.split(r",\s*", s["name"].lower()), lambda s: s["name"].lower().startswith(wanted))
    if wanted and (found := next((s for test in tests for s in stores if test(s)), None)):
        return found
    raise CliError(f"없는 저장소: {name} → 쓸 수 있는 이름: {', '.join(s['id'] for s in stores)}")


def _pick_tables(info: dict[str, Any], name: str | None) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """저장소의 (파일, 표) 목록. name 은 파일이나 표의 이름이며, 같은 이름이 없으면 그 글자가 든 이름을 모두 고른다."""
    pairs = [(f, t) for f in info["files"] for t in f["tables"]]
    if not name:
        return pairs
    wanted = name.strip().lower()
    names = lambda f, t: [n.lower() for n in (t["id"], t["name"], f["name"], f["path"], cli_views.table_title(f, t["name"])) if n]
    found = [p for p in pairs if wanted in names(*p)] or [p for p in pairs if any(wanted in n for n in names(*p))]
    if not found:
        have = ", ".join(cli_views.table_title(f, t["name"]) for f, t in pairs[:20]) + (f" 외 {len(pairs) - 20}개" if len(pairs) > 20 else "")
        raise CliError(f"없는 표: {name} → " + (f"{info['name']} 의 표: {have}" if pairs else f"{info['name']} 에 표로 읽은 파일 없음"))
    return found


def _store_table(server: str, table_id: str, *, find: str = "", exposed: bool = False, limit: int | None = None, newest: int = 0) -> dict[str, Any]:
    """표 하나의 행. limit 이 None 이면 전체. newest 는 새로 저장된 행을 그 수만큼 찾을 때까지만 뒤에서부터 받는다."""
    table: dict[str, Any] = {}
    rows: list[dict[str, Any]] = []
    while True:
        params = {"id": table_id, "q": find, "exposed": str(exposed).lower(), "offset": len(rows), "limit": min(STORE_PAGE, limit or STORE_PAGE), "desc": str(bool(newest)).lower()}
        table = _request(server, "GET", "/api/stores/table", params=params).json()
        rows += table["rows"]
        if not table["rows"] or len(rows) >= (limit or table["total"]) or newest and sum(r["fresh"] for r in rows) >= newest:
            break
    table["rows"] = [r for r in rows if r["fresh"]] if newest else rows
    _fill_values(server, table)
    return table


def _exported(server: str, table_id: str) -> list[list[str]]:
    """표의 CSV 내보내기. 첫 줄은 열 이름, n 번 줄은 n 번 행."""
    csv.field_size_limit(1 << 24)
    text = _request(server, "GET", "/api/stores/export", params={"id": table_id}).content.decode("utf-8-sig")
    return list(csv.reader(textio.StringIO(text, newline="")))


def _fill_values(server: str, table: dict[str, Any]) -> None:
    """서버가 2,000자에서 자른 값을 채운다."""
    _fill_cells(server, table["id"], [(r["n"], k, c) for r in table["rows"] for k, c in enumerate(r["cells"]) if c["cut"]])


def _fill_cells(server: str, table_id: str, cells: Sequence[tuple[int, int, dict[str, Any]]]) -> None:
    """(행 번호, 열, 칸) 의 값을 CSV 내보내기에서 채운다 (칸마다 요청하지 않게 표에 한 번). 그 사이 바뀐 행은 cut 을 남긴다."""
    lines = _exported(server, table_id) if cells else []
    for n, k, cell in cells:
        text = lines[n][k] if n < len(lines) and k < len(lines[n]) else ""
        text = next((t for t in (text, text[1:]) if t.startswith(cell["v"])), "")       # 수식 방지용 ' 가 붙은 값은 떼고 비교
        if text:
            cell["v"], cell["cut"] = text, False


def _all_values(server: str, *, store: str, find: str, marked: bool, limit: int | None) -> dict[str, Any]:
    """모든 저장소의 값을 이은 목록 (GET /api/stores/values). limit 이 None 이면 전체. 여러 번에 나누어 받는 사이 저장소가 바뀌면 자리가 밀리므로 처음부터 다시 받는다."""
    for last in (False, False, True):
        rows: list[dict[str, Any]] = []
        notes: dict[str, None] = {}                         # 쪽마다 다를 수 있는 안내를 겹치지 않게 모은다
        at, rev, moved = 0, None, False
        while True:
            size = min(STORE_PAGE, limit - at) if limit else STORE_PAGE
            page = _request(server, "GET", "/api/stores/values", params={"offset": at, "limit": size, "q": find, "store": store, "marked": str(marked).lower()}).json()
            moved, rev = moved or rev not in (None, page["rev"]), page["rev"]
            rows += page["rows"]
            if page["note"]:
                notes[page["note"]] = None
            at += size                                      # 다시 읽지 못한 파일의 행은 빠져서 오므로 받은 수가 아니라 요청한 수만큼 옮긴다
            if moved and not last or at >= min(limit or page["total"], page["total"]):
                break
        if not moved:
            break
    if moved:
        notes["받는 동안 저장소가 바뀌어 겹치거나 빠진 행이 있을 수 있음"] = None
    cut: dict[str, list[tuple[int, int, dict[str, Any]]]] = {}
    for r in rows:
        for c in (c for c in r["cells"] if c["cut"]):
            cut.setdefault(r["ref"]["table"], []).append((r["ref"]["row"], c["col"], c))
    for table_id, cells in cut.items():
        _fill_cells(server, table_id, cells)
    return {"total": page["total"], "rev": page["rev"], "note": ", ".join(notes), "rows": rows}


def cmd_store(args: argparse.Namespace, io: IO) -> int:
    find = (args.find or "").strip()
    if args.find is not None and not find:
        raise CliError("빈 검색어 → --find 뒤에 찾을 글자 지정")
    if args.csv and (args.json or args.watch):
        raise CliError("--csv 는 --json, --watch 와 함께 지정 불가")
    if args.timeout is not None and not args.watch:
        raise CliError("--timeout 은 --watch 와 함께 지정")
    if args.all and (args.table or args.csv or args.watch):
        raise CliError("--all 은 표 이름, --csv, --watch 와 함께 지정 불가 → 표 하나는 --all 없이 xraygun store db users 처럼 지정")
    data = _read_stores(args.server, io, again=args.refresh)
    info = _pick_store(data, args.store) if args.store else None
    if args.all:
        return _store_all(args, io, data, info, find)
    if args.csv:
        if info is None:
            raise CliError("내보낼 저장소 지정 필요 → 예: xraygun store db users --csv users.csv")
        return _store_csv(args, io, info, find)
    if args.watch:
        return _store_watch(args, io, data, find)
    failed = 1 if data["state"] == "error" else 0
    if info is None and not find and not args.exposed:
        if args.json:
            io.json(data)
        else:
            page = io.new_page(args)
            cli_views.stores(page, _get_json(args.server, "/api/snapshot"), data, _get_json(args.server, "/api/manual")["entries"])
            io.page(page)
        return failed
    limit = None if args.full or args.json else STORE_ROWS
    picked: list[tuple[dict[str, Any], list[tuple[dict[str, Any], dict[str, Any]]]]] = []
    for s in [info] if info else data["stores"]:
        sheets = [(f, _store_table(args.server, t["id"], find=find, exposed=args.exposed, limit=limit)) for f, t in _pick_tables(s, args.table) if t["exposed"] or not args.exposed]
        picked.append((s, [(f, t) for f, t in sheets if t["total"] or not (find or args.exposed)]))
    if args.json:
        io.json({"store": info, "find": find, "exposed": args.exposed, "tables": [t for _, sheets in picked for _, t in sheets]})
    else:
        filters = _store_filters(args, find)
        page = io.new_page(args)
        if info:
            cli_views.store(page, info, picked[0][1], _get_json(args.server, "/api/manual")["entries"], filters, whole=not args.table)
        else:
            cli_views.matches(page, [(s, sheets) for s, sheets in picked if sheets], filters)
        io.page(page)
    if any(sheets for _, sheets in picked):
        io.raw_values()
    return failed


def _store_filters(args: argparse.Namespace, find: str) -> str:
    return ", ".join(t for t in ("표시된 값이 있는 행만" if args.exposed else "", f"찾는 글자 '{single_line(find)}'" if find else "") if t)


def _store_all(args: argparse.Namespace, io: IO, data: dict[str, Any], info: dict[str, Any] | None, find: str) -> int:
    """--all: 저장소와 표를 하나씩 열지 않고 모든 값을 이어서 본다. 로그는 맨 뒤에 온다."""
    got = _all_values(args.server, store=info["id"] if info else "", find=find, marked=args.exposed, limit=None if args.full or args.json else STORE_ALL_ROWS)
    if args.json:                                           # mark 는 values mark --name 에 그대로 쓰는 이름
        rows = [{**r, "cells": [{**c, "mark": cli_views.mark_name(r, c)} for c in r["cells"]]} for r in got["rows"]]
        io.json({"store": info["id"] if info else None, "find": find, "exposed": args.exposed, **got, "rows": rows})
    else:
        page = io.new_page(args)
        cli_views.values(page, got, {s["id"]: s["kind"] for s in data["stores"]}, single_line(info["name"]) if info else "모든 저장소의 값", _store_filters(args, find))
        io.page(page)
    if got["rows"]:
        io.raw_values()
    return 1 if data["state"] == "error" else 0


def _store_csv(args: argparse.Namespace, io: IO, info: dict[str, Any], find: str) -> int:
    """표 하나를 CSV 로 저장한다. 거르지 않으면 서버가 만든 파일 그대로."""
    pairs = _pick_tables(info, args.table)
    if len(pairs) != 1:
        raise CliError("CSV 로 저장할 표 하나 지정 필요 → " + (f"{info['id']} 의 표: {', '.join(cli_views.table_title(f, t['name']) for f, t in pairs)}" if pairs else "표로 읽은 파일 없음"))
    file, meta = pairs[0]
    if find or args.exposed:
        table, lines = _store_table(args.server, meta["id"], find=find, exposed=args.exposed), _exported(args.server, meta["id"])
        out = textio.StringIO(newline="")
        csv.writer(out).writerows([lines[0], *(lines[r["n"]] for r in table["rows"] if r["n"] < len(lines))])
        count, body = table["total"], out.getvalue().encode("utf-8-sig")
    else:
        count, body = meta["shown"], _request(args.server, "GET", "/api/stores/export", params={"id": meta["id"]}).content
    path = Path(args.csv)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
    except OSError as e:
        raise CliError(f"CSV 저장 실패: {_oserror_ko(e)}") from e
    io.say(f"CSV 저장: {path} ({cli_views.table_title(file, meta['name'])}, {count:,}행, {len(body):,} bytes)", soft_wrap=True)
    io.raw_values()
    return 0


def _store_watch(args: argparse.Namespace, io: IO, data: dict[str, Any], find: str) -> int:
    """--watch: 앱을 쓰는 동안 새로 생기거나 바뀐 행을 이어서 보인다. 저장소 이벤트가 오면 새 행이 있는 표만 다시 받는다."""
    seen: dict[str, Counter[tuple[str, ...]]] = {}
    turned_on = not data["watch"]
    page_args = argparse.Namespace(**{**vars(args), "project": None})

    def look(show: bool) -> None:
        nonlocal turned_on
        now = _get_json(args.server, "/api/stores")
        if show and not now["watch"]:                       # 다른 화면이나 명령에서 끈 경우
            _request(args.server, "POST", "/api/stores/watch", json={"on": True})
            turned_on = True
            io.note("변경 확인이 꺼져 있어 다시 켬")
        for s in [_pick_store(now, args.store)] if args.store else now["stores"]:
            for f, t in _pick_tables(s, args.table) if s["files"] or not args.table else ():
                table = _store_table(args.server, t["id"], find=find, exposed=args.exposed, newest=t["fresh"]) if t["fresh"] else {"rows": []}
                before, seen[t["id"]] = seen.get(t["id"], Counter()), Counter(tuple(c["v"] for c in r["cells"]) for r in table["rows"])
                left = seen[t["id"]] - before
                rows = []
                for r in reversed(table["rows"]):
                    key = tuple(c["v"] for c in r["cells"])
                    if left[key] > 0:
                        left[key] -= 1
                        rows.append(r)
                if not show or not rows:
                    continue
                if args.json:
                    for r in rows:
                        _write(_json_text({"at": now_iso(), "store": s["id"], "path": f["path"], "table": t["name"], "n": r["n"],
                                           "cells": [{"name": c["name"], **{k: v[k] for k in ("v", "x", "t")}} for c, v in zip(table["cols"], r["cells"])]}, None) + "\n")
                else:
                    page = io.new_page(page_args)
                    cli_views.changes(page, f, table, rows)
                    io.page(page)

    look(False)                                             # 이미 새 행으로 표시된 것은 시작할 때 보이지 않는다
    if turned_on:
        _request(args.server, "POST", "/api/stores/watch", json={"on": True})
    io.raw_values()
    io.note(f"새로 생기거나 바뀐 행을 이어서 출력 ({data['interval']:g}초마다 확인), 끝내려면 Ctrl+C")
    try:
        return _run_follow(args.server, want=("stores", "snapshot"), timeout=args.timeout, printer=lambda ev: look(True) if ev.get("state") != "reading" else None, io=io)
    finally:
        if turned_on:
            with contextlib.suppress(CliError):
                _request(args.server, "POST", "/api/stores/watch", json={"on": False})


def _manual_items(snap: dict[str, Any]) -> list[dict[str, Any]]:
    """수동 점검표의 항목과 확인 방법(how). 확인 방법은 이 버전의 항목 설명에서 읽는다 (스냅샷에는 싣지 않음)."""
    from . import knowledge

    platform = str((snap.get("target") or {}).get("platform") or "android")
    return [{**it, "how": (knowledge.explain(str(it["id"]), platform) or {}).get("retest") or ""} for it in snap["items"] if cli_views.listed(it)]


def cmd_manual(args: argparse.Namespace, io: IO) -> int:
    """직접 확인할 것: 수동 점검표의 항목과 도구가 읽지 못하는 저장소."""
    data = _get_json(args.server, "/api/manual")
    entries = [{"no": n, **m} for n, m in enumerate(data["entries"], 1)]
    saving = args.result is not None or args.note is not None
    if not args.entry:
        if saving:
            raise CliError("결과를 저장할 번호 필요 → 예: xraygun manual 9 --result fail --note \"비고\"")
        snap = _get_json(args.server, "/api/snapshot")
        items = _manual_items(snap)
        if args.json:
            left = sum(not cli_views.checked(it) for it in items)
            io.json({**data, "entries": entries, "checklist": {"total": len(items), "left": left, "items": [
                {**{k: it.get(k) for k in ("id", "group", "title", "headline", "severity", "finding_count", "how")}, "status": cli_views.status_of(it),
                 "locked": bool((it.get("state") or {}).get("locked")), "note": (it.get("state") or {}).get("note") or ""} for it in items]}})
        else:
            page = io.new_page(args)
            cli_views.manuals(page, snap, entries, items, [it for it in snap["items"] if it.get("manual_list") and not cli_views.listed(it)])
            io.page(page)
        return 0
    wanted = args.entry.strip().lower()
    entry = next((m for m in entries if wanted in (str(m["no"]), m["id"])), None)
    if entry is None and re.fullmatch(r"[a-z_]+-\d+", wanted):                 # 수동 점검표의 항목
        if saving:
            raise CliError(f"점검 항목의 결과는 set 으로 저장 → xraygun set {wanted.upper()} {'pending' if args.result == 'none' else args.result or 'pass'} --note \"비고\"")
        args.item = args.entry
        return cmd_vuln(args, io)
    if entry is None:
        raise CliError(f"없는 번호: {args.entry} → 1부터 {len(entries)}, 목록은 xraygun manual")
    if saving:                                              # 하나만 지정하면 다른 하나는 저장된 값을 유지
        body = {"result": entry["result"] if args.result is None else None if args.result == "none" else args.result, "note": entry["note"] if args.note is None else args.note}
        entry = {"no": entry["no"], **_request(args.server, "POST", f"/api/manual/{quote(entry['id'], safe='')}", json=body).json()}
    if args.json:
        io.json(entry)
    elif saving:
        io.say(f"저장: {entry['no']}번 {entry['name']} → {STATUS_KO.get(entry['result'] or '', '판정 없음')}" + (f", 비고: {_one_line(entry['note'], 200)}" if entry["note"] else ""))
        io.say("점검 항목의 판정은 바뀌지 않음" + (f" → 바꾸려면 xraygun set {entry['items'][0]} {entry['result']}" if entry["result"] and entry["items"] else ""), soft_wrap=True)
    else:
        titles = {it["id"]: cli_views.headline(it) for it in _get_json(args.server, "/api/items")}
        page = io.new_page(args)
        cli_views.manual(page, entry["no"], entry, data["tools"], titles)
        io.page(page)
    return 0


# --------------------------------------------------------------------------- 명령: set / note / run / report

def _print_item_result(payload: dict[str, Any], io: IO) -> None:
    st = payload.get("state") or {}
    status = st.get("status", "pending")
    line = Text(f"{payload.get('id', '')} {payload.get('title', '')}: ")
    line.append(STATUS_KO.get(status, status), style=STATUS_STYLE.get(status, ""))
    line.append(" (수동 판정 고정)" if st.get("locked") else " (잠금 해제)", style="dim")
    if st.get("note"):
        line.append(f" - 비고: {_one_line(st.get('note'), 200)}")
    io.out.print(line)


def cmd_set(args: argparse.Namespace, io: IO) -> int:
    status = _resolve_status(args.status, manual=True)
    payload = _request(args.server, "POST", f"/api/items/{args.item}/status",
                       json={"status": status, "note": args.note, "by": args.by}).json()
    _print_item_result(payload, io)
    return 0


def cmd_note(args: argparse.Namespace, io: IO) -> int:
    payload = _request(args.server, "POST", f"/api/items/{args.item}/status",
                       json={"status": None, "note": args.text, "by": args.by}).json()
    _print_item_result(payload, io)
    return 0


def cmd_run(args: argparse.Namespace, io: IO) -> int:
    if args.all:
        _request(args.server, "POST", "/api/run-all", params={"include_locked": str(bool(args.include_locked)).lower()})
        io.say("전체 자동 점검 실행 요청 완료" + (" (수동 판정 고정 항목 포함)" if args.include_locked else " (수동 판정 고정 항목 제외)"))
        io.say("진행 상황 확인: xraygun watch 또는 xraygun status")
        return 0
    if not args.items:
        raise CliError("실행할 항목 ID 를 지정하거나 --all 옵션 사용")
    rc = 0
    unlock = bool(args.include_locked)
    for item_id in args.items:
        try:
            # 수동 판정 고정 항목은 unlock=true 없이는 서버가 409 로 거부한다 (잠금 유지)
            _request(args.server, "POST", f"/api/items/{item_id}/run", params={"unlock": "true"} if unlock else None)
        except CliError as e:
            if e.status == 409:
                io.error(f"{item_id}: 직접 정한 판정이 고정되어 있어 실행하지 않음 → 고정을 풀고 다시 점검하려면 --include-locked 추가")
            else:
                io.error(f"{item_id}: {e}")
            rc = 1
            continue
        io.say(f"{item_id}: 자동 점검 실행 요청 완료" + (" (수동 판정 고정 항목이면 잠금 해제, 자동 결과 없으면 수동 판정 유지)" if unlock else ""))
    return rc


def _enrich_report_snapshot(server: str, snap: dict[str, Any]) -> dict[str, Any]:
    """report --json: 서버의 캡처 세션 목록(/api/flows/sessions)과 호스트 인벤토리(/api/flows/hosts)를 스냅샷 traffic 에, 직접 확인한
    저장소(/api/manual)와 덤프 목록(/api/dumps)을 스냅샷에 덧붙인다 (서버의 /api/report.md 가 report.enrich_snapshot 으로 하는 것과 같은
    보강, §8.6 세션 표·호스트 표). 조회 실패는 무시한다."""
    def listed(path: str, key: str) -> list[dict[str, Any]] | None:
        try:
            return _get_json(server, path)[key]
        except CliError:                                    # 그 기능이 없는 서버 → 보고서에서 그 부분만 빠진다
            return None

    checked = listed("/api/manual", "entries")
    snap = enrich_snapshot(snap, dumps=listed("/api/dumps", "dumps"), stores=None if checked is None else [m for m in checked if m["result"] or m["note"]])
    traffic = snap.get("traffic") if isinstance(snap, dict) else None
    if not isinstance(traffic, dict):
        return snap
    for key, path in (("session_list", "/api/flows/sessions"), ("host_rows", "/api/flows/hosts")):
        try:
            data = _get_json(server, path)
        except CliError:
            continue
        rows = data.get("sessions") if isinstance(data, dict) else data
        if isinstance(rows, list):
            traffic[key] = [r for r in rows if isinstance(r, dict)]
    _annotate_report_pins(server, snap)
    return snap


REPORT_PIN_LOOKUP_LIMIT = 200       # report --json 이 GET /api/flows/{id} 로 확인하는 수동 지정 플로우 증적 수 상한


def _annotate_report_pins(server: str, snap: dict[str, Any]) -> None:
    """report --json: 수동 지정 플로우 증적을 GET /api/flows/{id} 로 확인해 present 를 붙인다 (서버 /api/report.md 의 annotate_pins 와 같은
    표시; 404 → present=False). 후킹 이벤트 참조는 세션별 파일 조회 REST 가 없어 그대로 둔다. 연결 오류는 표시 생략."""
    cache: dict[str, bool] = {}
    for it in snap.get("items") or []:
        st = it.get("state") if isinstance(it, dict) else None
        pins = st.get("pinned") if isinstance(st, dict) else None
        for p in pins if isinstance(pins, list) else []:
            if not isinstance(p, dict) or p.get("kind") != "flow":
                continue
            ref = str(p.get("ref") or "")
            if ref not in cache:
                if len(cache) >= REPORT_PIN_LOOKUP_LIMIT:
                    continue
                try:
                    _request(server, "GET", f"/api/flows/{quote(ref, safe='')}")
                    cache[ref] = True
                except CliError as e:
                    if e.status != 404:
                        continue
                    cache[ref] = False
            p["present"] = cache[ref]


def cmd_report(args: argparse.Namespace, io: IO) -> int:
    if args.format == "json":
        if args.sections is not None:
            raise CliError("--sections 는 Markdown 보고서 전용 → --format md 로 실행")
        text = render_json(_enrich_report_snapshot(args.server, _get_json(args.server, "/api/snapshot")))
    else:
        try:
            sections = section_ids(args.sections)
        except ValueError as e:
            raise CliError(str(e)) from e
        text = _request(args.server, "GET", "/api/report.md", params={} if args.sections is None else {"sections": ",".join(sections)}).text
        if len(sections) < len(SECTIONS) and "\n- 실은 내용: " not in text:      # 절을 고르지 못하는 이전 버전 서버는 전체를 보낸다
            raise CliError("서버가 --sections 를 지원하지 않는 버전 → 서버를 이 버전의 'xraygun serve' 로 다시 시작")
    if args.output:
        path = Path(args.output)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        except OSError as e:
            raise CliError(f"보고서 저장 실패: {e}") from e
        io.say(f"보고서 저장: {path} ({args.format}, {len(text.encode('utf-8'))} bytes)", soft_wrap=True)
    else:
        io.raw(text)
    io.raw_values()
    return 0


# --------------------------------------------------------------------------- 명령: items / checks / checklists / standards

def cmd_items(args: argparse.Namespace, io: IO) -> int:
    checklist = _checklist_for(args)
    payloads = [dict(it.to_dict(), group_title=checklist.group_title(it.group)) for it in checklist.items]
    _check_groups(checklist.to_dict(), args.group)
    items = _filter_items(payloads, group=args.group, platform=args.platform)
    if args.json:
        io.json({"checklist": checklist.to_dict(), "items": items})
        return 0
    io.say(f"체크리스트: {checklist.name} (v{checklist.version}) - {checklist.source}", style="bold")
    filters = [f"그룹 {args.group}" if args.group else "", f"플랫폼 {args.platform}" if args.platform else ""]
    io.say(f"항목 {len(items)}개 / 전체 {len(checklist.items)}개" + (" / 필터: " + ", ".join(f for f in filters if f) if any(filters) else ""))
    if not items:
        io.say("표시할 항목 없음 (필터 조건 확인)")
        return 0
    for g in checklist.groups:
        gi = [it for it in items if it["group"] == g["id"]]
        if not gi:
            continue
        table = _table(f"{g.get('title', g['id'])} ({g['id']})", "ID", "항목", "심각도", "방식", "플랫폼",
                       "MASVS", "MASWE", "MASTG", "Top10")
        table.columns[0].no_wrap = True
        for it in gi:
            table.add_row(it["id"], it["title"], SEVERITY_KO.get(it["severity"], it["severity"]),
                          METHOD_KO.get(it["method"], it["method"]), ", ".join(it["platform"]),
                          it["masvs"] or "-", ", ".join(it["maswe"]) or "-", ", ".join(it["mastg"]) or "-",
                          ", ".join(it["mtop10"]) or "-")
        io.table(table)
    return 0


def cmd_checks(args: argparse.Namespace, io: IO) -> int:
    from .checks import list_checks

    infos = list_checks()
    if args.json:
        io.json([{"name": c.name, "description": c.description, "platforms": list(c.platforms)} for c in infos])
        return 0
    table = _table(f"자동 점검 플러그인 {len(infos)}개", "플러그인", "플랫폼", "설명")
    table.columns[0].no_wrap = True
    for c in infos:
        table.add_row(c.name, ", ".join(c.platforms), c.description)
    io.table(table)
    return 0


def cmd_checklists(args: argparse.Namespace, io: IO) -> int:
    names = builtin_checklists()
    rows: list[dict[str, Any]] = []
    for name in names:
        try:
            cl = load_checklist(name)
            rows.append({"name": name, "version": cl.version, "title": cl.name, "groups": len(cl.groups),
                         "items": len(cl.items), "source": cl.source, "error": None})
        except Exception as e:  # noqa: BLE001 - 손상된 체크리스트도 목록에는 표시
            rows.append({"name": name, "version": "-", "title": "-", "groups": 0, "items": 0, "source": "", "error": str(e)})
    if args.json:
        io.json(rows)
        return 0
    if not rows:
        io.say("내장 체크리스트 없음 (python scripts/merge_checklist.py 로 xraygun/checklists/mobile_masvs_ko.yaml 생성)")
        return 0
    table = _table(f"내장 체크리스트 {len(rows)}개", "이름", "버전", "제목", "그룹", "항목", "비고")
    table.columns[0].no_wrap = True
    for r in rows:
        table.add_row(r["name"], r["version"], r["title"], str(r["groups"]), str(r["items"]),
                      f"로드 실패: {r['error']}" if r["error"] else "")
    io.table(table)
    io.say("사용: xraygun.yaml 의 checklist 에 이름 지정, 또는 xraygun items --checklist <이름>")
    return 0


def describe_standard(ref: str) -> dict[str, Any] | None:
    """표준 ID 조회 결과를 표 출력용 공통 구조로 정리. 알 수 없는 ID 는 None."""
    info = lookup(ref)
    if not info:
        return None
    rid = info["id"]
    row = {"id": rid, "title": info.get("title", rid), "kind": "", "category": "", "masvs": [], "platform": [],
           "url": info.get("url", ""), "detail": ""}
    if rid.startswith("MASWE-"):
        row.update(kind="MASWE", category=str(info.get("category") or ""), masvs=list(info.get("masvs") or []),
                   platform=list(info.get("platform") or []))
        cwe = info.get("cwe") or []
        row["detail"] = ("CWE: " + ", ".join(str(c) for c in cwe)) if cwe else ""
    elif rid.startswith("MASTG-TEST-"):
        mw = maswe_index()
        masvs: list[str] = []
        for w in info.get("maswe") or []:
            for m in (mw.get(str(w).upper()) or {}).get("masvs") or []:
                if m not in masvs:
                    masvs.append(m)
        row.update(kind=f"MASTG 테스트 ({info.get('version', 'v2')})",
                   category=", ".join(str(t) for t in (info.get("type") or [])) or "-", masvs=masvs,
                   platform=[str(info.get("platform") or "")] if info.get("platform") else [])
        parts = ["MASWE: " + ", ".join(info.get("maswe") or [])] if info.get("maswe") else []
        if info.get("status"):
            parts.append(f"상태: {info['status']}")
        row["detail"] = " / ".join(parts)
    elif rid.startswith("MASVS-"):
        row.update(kind="MASVS 컨트롤", category=rid.rsplit("-", 1)[0], masvs=[rid], platform=["android", "ios"])
    else:
        row.update(kind="Mobile Top 10 2024", category="OWASP Mobile Top 10", platform=["android", "ios"])
    return row


def cmd_standards(args: argparse.Namespace, io: IO) -> int:
    rows: list[dict[str, Any]] = []
    rc = 0
    for ref in args.ids:
        row = describe_standard(ref)
        if row is None:
            io.error(f"알 수 없는 표준 ID: {ref} (MASVS-<CAT>-n, MASWE-nnnn, MASTG-TEST-nnnn, M1-M10)")
            rc = 1
            continue
        rows.append(row)
    if args.json:
        io.json(rows)
        return rc
    if rows:
        table = _table("표준 조회", "ID", "제목", "구분", "분류", "MASVS 매핑", "플랫폼", "URL")
        table.columns[0].no_wrap = True
        for r in rows:
            table.add_row(r["id"], r["title"], r["kind"], r["category"] or "-", ", ".join(r["masvs"]) or "-",
                          ", ".join(r["platform"]) or "-", r["url"] or "-")
        io.table(table)
        for r in rows:
            if r["detail"]:
                io.say(f"{r['id']}: {r['detail']}")
    return rc


# --------------------------------------------------------------------------- 명령: pull

def _relative_to_project(cfg: ProjectConfig, path: str) -> str:
    try:
        return str(Path(path).resolve().relative_to(cfg.base_dir.resolve()))
    except ValueError:
        return str(path)


def _default_pull_dir(cfg: ProjectConfig) -> Path:
    if cfg.demo and cfg.target.evidence_dir:
        return Path(cfg.target.evidence_dir).parent / "apk"
    return cfg.base_dir / ".xraygun" / "apk"


def update_project_target(path: str | Path, values: dict[str, Any]) -> Path:
    """xraygun.yaml 의 target 키를 갱신 (YAML 재직렬화, 주석 미보존). values["extra"] 는 기존 target.extra 와 병합한다."""
    p = Path(path)
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as e:
        raise CliError(f"설정 파일 읽기 실패: {p}: {e}") from e
    if not isinstance(data, dict):
        raise CliError(f"설정 파일 형식 오류: {p} (최상위가 매핑이 아님)")
    target = data.get("target") or {}
    if not isinstance(target, dict):
        raise CliError(f"설정 파일 형식 오류: {p} (target 이 매핑이 아님)")
    values = dict(values)
    extra_values = values.pop("extra", None)
    target.update(values)
    if isinstance(extra_values, dict):
        current = target.get("extra") if isinstance(target.get("extra"), dict) else {}
        current.update(extra_values)
        target["extra"] = current
    data["target"] = target
    try:
        p.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False, default_flow_style=False), encoding="utf-8")
    except OSError as e:
        raise CliError(f"설정 파일 쓰기 실패: {p}: {e}") from e
    return p


def _pull_list(adb: Any, user: int | None, io: IO, as_json: bool) -> int:
    """`xraygun pull --list`: 설치된 서드파티 패키지(pm list packages -3 -f)와 versionName 을 표로 보여 target.package 선택을 돕는다."""
    from .checks.adb import AdbError, list_packages, package_versions

    try:
        rows = list_packages(adb, third_party=True, user=user)
    except AdbError as e:
        raise CliError(f"패키지 목록 조회 실패: {e}") from e
    versions = package_versions(adb) if rows else {}
    for r in rows:
        r["version"] = versions.get(r["package"], "")
    if as_json:
        io.json({"user": user, "packages": rows})
        return 0
    scope = f"Android 사용자 {user}" if user is not None else "기본 사용자"
    table = _table(f"설치된 서드파티 패키지 {len(rows)}개 ({adb.description}, {scope}, pm list packages -3 -f)", "패키지", "버전", "APK 경로")
    table.columns[0].no_wrap = True
    for r in rows:
        table.add_row(r["package"], r["version"] or "-", r["path"] or "-")
    io.table(table)
    if not versions and rows:
        io.say("버전 조회 실패 (dumpsys package packages) → 버전 열 생략")
    io.say("대상 선택: xraygun.yaml 의 target.package 에 패키지명 기재 (업무 프로필·Secure Folder 앱은 target.extra.user 에 사용자 id 지정)")
    return 0


def write_artifact(evidence_dir: str | None, artifact: dict[str, Any]) -> Path | None:
    """<evidence_dir>/artifact.json 저장 (evidence_dir 미설정이면 None). 엔진 스냅샷의 artifact 가 이 파일을 읽는다."""
    if not evidence_dir:
        return None
    path = Path(evidence_dir) / "artifact.json"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(artifact, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError as e:
        raise CliError(f"artifact.json 저장 실패: {path}: {e}") from e
    return path


def _artifact_lines(artifact: dict[str, Any]) -> list[str]:
    signer = artifact.get("signer") or {}
    sha = (signer.get("sha256") or "") if isinstance(signer, dict) else ""
    lines = [
        f"  package: {artifact.get('package')}",
        f"  path: {artifact.get('path')}",
        f"  sha256: {artifact.get('sha256')}",
        f"  size: {artifact.get('size')}",
        f"  version: {artifact.get('version_name') or '-'} (versionCode {artifact.get('version_code') if artifact.get('version_code') is not None else '-'})",
        f"  sdk: minSdk {artifact.get('min_sdk') if artifact.get('min_sdk') is not None else '-'}, "
        f"targetSdk {artifact.get('target_sdk') if artifact.get('target_sdk') is not None else '-'}",
        f"  debuggable: {artifact.get('debuggable') if artifact.get('debuggable') is not None else '-'}",
        f"  signer: {('SHA-256 ' + sha) if sha else (signer.get('error') if isinstance(signer, dict) and signer.get('error') else '미수집')}",
        f"  splits: {len(artifact.get('splits') or [])}개",
        f"  collected_at: {artifact.get('collected_at')}",
    ]
    lines += [f"  note: {n}" for n in artifact.get("notes") or []]
    return lines


def cmd_pull(args: argparse.Namespace, io: IO) -> int:
    cfg = _load_cfg(args)
    t = cfg.target
    if t.platform != "android":
        raise CliError(f"APK 추출은 Android 대상에서만 지원 (현재 platform: {t.platform})")
    try:
        from .checks.adb import AdbError, android_user, base_apk, build_artifact, decompile, is_config_split, pull_apk
        from .cli_devices import write_target
    except ImportError as e:
        raise CliError(f"APK 추출 보조 함수(xraygun.checks.adb.pull_apk / decompile)를 불러올 수 없음: {e}") from e

    try:
        user = android_user(t)
    except ValueError as e:
        raise CliError(str(e)) from e
    adb = _project_adb(cfg)
    ok, why = adb.available()
    if not ok:
        raise CliError(f"adb 사용 불가: {why}")
    if getattr(args, "list", False):
        return _pull_list(adb, user, io, as_json=bool(getattr(args, "json", False)))
    if getattr(args, "json", False) and getattr(args, "update", False):
        raise CliError("--json 과 --update 는 함께 쓸 수 없음 → --update 로 설정을 고친 뒤 --json 으로 다시 실행")
    if getattr(args, "update", False) and cfg.demo:
        raise CliError("--update 는 프로젝트 설정 파일(-p FILE)이 있을 때만 사용 가능")
    if not t.package:
        raise CliError("target.package (패키지명) 미설정 → xraygun pull --list 로 설치 패키지를 확인해 기재")
    out_dir = Path(args.out) if args.out else _default_pull_dir(cfg)
    as_json = bool(getattr(args, "json", False))
    if not as_json:
        io.say(f"APK 추출: {t.package} ({adb.description}" + (f", Android 사용자 {user}" if user is not None else "") + f") → {out_dir}",
               soft_wrap=True)
    try:
        paths = pull_apk(adb, t.package, out_dir, user=user)
    except AdbError as e:
        raise CliError(f"APK 추출 실패: {e}") from e
    if not paths:
        raise CliError(f"기기에 패키지 {t.package} 미설치 (pm path 결과 없음) → xraygun pull --list 로 패키지명·설치 사용자 확인")
    base = base_apk(paths) or paths[0]
    decomp_targets = [p for p in paths if not is_config_split(p)]  # base.apk + feature split (split_config.* 는 코드 없음)

    def note_for(p: str) -> str:
        if p == base:
            return "base APK" + (" (디컴파일 대상)" if args.decompile else "")
        if is_config_split(p):
            return "설정 split(ABI·언어·밀도) → 디컴파일 제외"
        return "feature split" + (" (디컴파일 대상)" if args.decompile else "")

    def shown(p: str) -> str:
        # 파일 열은 추출 디렉터리 기준 이름 (디렉터리 전체 경로는 바로 위 'APK 추출: … → <디렉터리>' 줄): 전체 경로를 표 열 폭에서 접으면
        # 긴 TMPDIR·작업 경로에서 'split_config.arm64_v8a.apk' 같은 파일 이름이 접힘 경계에서 두 줄로 갈라짐
        try:
            return str(Path(p).relative_to(out_dir))
        except ValueError:
            return str(p)

    table = _table(f"추출 파일 {len(paths)}개", "파일", "크기", "비고")
    for p in paths:
        try:
            size = f"{Path(p).stat().st_size:,} bytes"
        except OSError:
            size = "-"
        table.add_row(shown(p), size, note_for(p))
    table.columns[0].no_wrap = True                                         # 파일 이름은 접지 않고 비고 열이 좁아짐
    if not as_json:
        io.table(table)

    artifact = build_artifact(adb, t.package, paths, user=user)
    artifact_path = write_artifact(t.evidence_dir, artifact)
    if artifact_path and not as_json:
        io.say(f"산출물 정보 저장: {artifact_path}", style="bold", soft_wrap=True)
        for line in _artifact_lines(artifact):
            io.say(line, soft_wrap=True)

    suggest: dict[str, Any] = {"apk": base}
    extra_manifests: list[str] = []
    dec_messages: list[str] = []
    if args.decompile:
        dec_root = out_dir / "decompiled"
        if not as_json:
            io.say(f"디컴파일 실행 (apktool, jadx): {len(decomp_targets)}개 APK → {dec_root}/apktool_<이름>, jadx_<이름>", soft_wrap=True)
        any_ok = False
        for p in decomp_targets:
            label = Path(p).stem
            res = decompile(p, dec_root, label=label)
            for msg in res.get("messages") or []:
                dec_messages.append(f"[{label}] {msg}")
            any_ok = any_ok or bool(res.get("ok"))
            if res.get("manifest"):
                if p == base:
                    suggest["manifest"] = res["manifest"]
                else:
                    extra_manifests.append(res["manifest"])
        if not as_json:
            for msg in dec_messages:
                io.say(f"- {msg}", soft_wrap=True)
        if any_ok:
            # 부모 디렉터리를 source_dir 로 두어 source.* 플러그인이 base 와 feature split 의 소스·리소스를 함께 스캔
            suggest["source_dir"] = str(dec_root)
    rel = {k: _relative_to_project(cfg, v) for k, v in suggest.items()}
    rel_manifests = [_relative_to_project(cfg, m) for m in extra_manifests]
    if as_json:
        io.json({"package": t.package, "user": user, "paths": paths, "base": base, "artifact": artifact,
                 "artifact_path": str(artifact_path) if artifact_path else None,
                 "suggest": dict(rel, **({"extra": {"manifests": rel_manifests}} if rel_manifests else {})),
                 "decompile": dec_messages})
        return 0
    io.say("xraygun.yaml target 권장 값:", style="bold")
    for key in ("apk", "manifest", "source_dir"):
        if key in rel:
            io.say(f"  {key}: {rel[key]}", soft_wrap=True)                 # xraygun.yaml 에 붙여 넣는 값
    if rel_manifests:
        io.say("  extra:")
        io.say("    manifests:  # feature split 매니페스트 (manifest.* 플러그인이 base 와 병합)")
        for m in rel_manifests:
            io.say(f"      - {m}", soft_wrap=True)
    if args.update:
        values: dict[str, Any] = dict(rel)
        if rel_manifests:
            values["extra"] = {"manifests": rel_manifests}
        path = Path(args.project or DEFAULT_PROJECT_FILE)
        kept = write_target(path, values)
        keys = list(rel) + (["extra.manifests"] if rel_manifests else [])
        io.say(f"설정 파일 갱신: {path} (target.{', target.'.join(keys)}){'' if kept else ' - YAML 재직렬화로 주석은 유지되지 않음'}", soft_wrap=True)
    else:
        io.say("설정 반영: 위 값을 xraygun.yaml 의 target 에 기재하거나 --update 옵션으로 자동 갱신")
    return 0


# --------------------------------------------------------------------------- 명령: doctor

def doctor_rows(cfg: ProjectConfig | None) -> list[dict[str, Any]]:
    """도구 설치 여부와 (프로젝트가 있으면) 기기 연결 상태를 조사한다."""
    rows: list[dict[str, Any]] = []
    for name, purpose, platform, hint in DOCTOR_TOOLS:
        path = shutil.which(name)
        rows.append({"component": name, "purpose": purpose, "platform": platform, "installed": bool(path),
                     "status": "설치" if path else "미설치", "detail": path or "", "hint": "" if path else hint})
    spec = importlib.util.find_spec("androguard")
    version = ""
    if spec:
        try:
            from importlib.metadata import version as _version
            version = _version("androguard")
        except Exception:  # noqa: BLE001
            version = ""
    rows.append({"component": "androguard", "purpose": "APK 직접 분석 (매니페스트, META-INF) - Python 패키지", "platform": "android",
                 "installed": bool(spec), "status": "설치" if spec else "미설치",
                 "detail": (f"v{version}" if version else (spec.origin or "")) if spec else "", "hint": "" if spec else ANDROGUARD_HINT})
    if cfg is not None:
        t = cfg.target
        if t.platform == "android":
            backend = _project_adb(cfg)
            ok, why = backend.available()
            rows.append({"component": "Android 기기", "purpose": "adb 연결 상태 (target.device)", "platform": "android",
                         "installed": ok, "status": ("연결됨 (시뮬레이션)" if t.device == "demo" else "연결됨") if ok else "미연결",
                         "detail": backend.description if ok else f"{backend.description}: {why}",
                         "hint": "" if ok else ANDROID_DEVICE_HINT})
            if ok:
                rows.append(_device_user_row(backend, t))
        elif t.platform == "ios":
            from .checks import make_ios

            backend = make_ios(t.device)
            ok, why = backend.available()
            rows.append({"component": "iOS 기기", "purpose": "iOS 연결 상태 (target.device)", "platform": "ios",
                         "installed": ok, "status": ("연결됨 (시뮬레이션)" if t.device == "demo" else "연결됨") if ok else "미연결",
                         "detail": backend.description if ok else f"{backend.description}: {why}",
                         "hint": "" if ok else "USB 연결 후 기기에서 신뢰 설정, xraygun devices 로 연결 상태와 UDID 확인, 시뮬레이션은 target.device: demo"})
        monitor = _engine_options(cfg)
        rows.append({"component": "기기 모니터", "purpose": "기기 연결 상태 감시 주기 (engine.device_poll, 서버 실행 중 동작)",
                     "platform": t.platform, "installed": True, "status": f"{monitor['device_poll']}초 주기",
                     "detail": f"max_parallel={monitor['max_parallel']}, watch_inputs={'on' if monitor['watch_inputs'] else 'off'}",
                     "hint": ""})
    rows.extend(p12_doctor_rows(cfg))
    return rows


def _p12_row(name: str, platform: str, *, installed: bool, status: str, detail: str = "", hint_vars: dict[str, Any] | None = None,
             hint: str | None = None, lines: Sequence[str] | None = None) -> dict[str, Any]:
    """doctor 행. lines 는 표 아래 '상세' 블록에 한 번 적는 전체 확인 줄 (표의 detail 은 한 줄 요약)."""
    purpose = next(p for n, p, _plat, _h in P12_DOCTOR_ROWS if n == name)
    text = ""
    if not installed:
        text = hint if hint is not None else P12_DOCTOR_HINTS[name]
        for key, value in (hint_vars or {}).items():
            text = text.replace("{" + key + "}", str(value))
    row = {"component": name, "purpose": purpose, "platform": platform, "installed": installed, "status": status, "detail": detail,
           "hint": text}
    if lines is not None:
        row["lines"] = [str(line) for line in lines]
    return row


def _package_version(name: str) -> str:
    try:
        from importlib.metadata import version as _version
        return _version(name)
    except Exception:  # noqa: BLE001
        return ""


def _listener_open(host: str, port: int, timeout: float = 0.5) -> tuple[bool, str]:
    """traffic.proxy_listen 에 TCP 접속 시도 (0.5초)."""
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True, ""
    except OSError as e:
        return False, e.strerror or str(e) or e.__class__.__name__


def _resolve_ca_file(cfg: ProjectConfig | None, explicit: str | None = None) -> Path | None:
    """프록시 CA 파일: --file > traffic.ca_file > (mitmproxy 이고 파일이 있을 때) 홈 디렉터리의 .mitmproxy 기본 경로 > --demo 의 데모 CA."""
    if explicit:
        return Path(explicit).expanduser()
    if cfg is not None and getattr(cfg.traffic, "ca_file", None):
        return Path(cfg.traffic.ca_file)
    if cfg is not None and cfg.demo:
        try:
            from .deviceproxy import demo_ca_file
        except ImportError:
            return None
        from .config import demo_work_dir
        return demo_ca_file(demo_work_dir(cfg.target.platform))
    if (cfg is None or getattr(cfg.traffic, "proxy_tool", "mitmproxy") == "mitmproxy") and MITMPROXY_DEFAULT_CA.is_file():
        return MITMPROXY_DEFAULT_CA
    return None


def _active_session_from_file(evidence_dir: str) -> tuple[int, str | None]:
    """flows/sessions.json (schema xraygun.sessions/1) → (세션 수, 활성 세션 id). 파일이 없거나 손상이면 (0, None)."""
    path = Path(evidence_dir) / "flows" / "sessions.json"
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return 0, None
    if not isinstance(doc, dict):
        return 0, None
    sessions = doc.get("sessions") if isinstance(doc.get("sessions"), list) else []
    active = doc.get("active")
    if not active:
        active = next((s.get("id") for s in sessions if isinstance(s, dict) and s.get("ended") is None), None)
    return len(sessions), (str(active) if active else None)


def p12_doctor_rows(cfg: ProjectConfig | None) -> list[dict[str, Any]]:
    """후킹·트래픽 행 (§8.5). 환경 행(frida, 브리지 번들, mitmdump, iOS 안내)은 항상, 기기·설정 의존 행은 프로젝트가 있을 때만."""
    platform = cfg.target.platform if cfg is not None else "android"
    rows: list[dict[str, Any]] = []
    frida_spec = importlib.util.find_spec("frida")
    frida_version = _package_version("frida") if frida_spec else ""
    rows.append(_p12_row("frida", platform, installed=bool(frida_spec), status="설치" if frida_spec else "미설치",
                         detail=(f"v{frida_version}" if frida_version else (frida_spec.origin or "")) if frida_spec else ""))
    bridges_dir = getattr(cfg.hooks, "bridges_dir", None) if cfg is not None else None
    try:
        from .hooks.bridges import BridgeBundles
    except ImportError as e:
        rows.append(_p12_row("브리지 번들", platform, installed=False, status="확인 불가", detail=f"{HOOKS_PACKAGE_MISSING} ({e})"))
    else:
        bundles = BridgeBundles(bridges_dir)
        info = bundles.info()
        present = [b for b in info.get("bundles", {}).values() if b.get("present")]
        mismatched = [name for name, b in info.get("bundles", {}).items() if b.get("match") is False]
        ok = len(present) == len(info.get("bundles", {})) and not mismatched
        detail = bundles.summary() + (f" / 해시 불일치: {', '.join(mismatched)}" if mismatched else "")
        for warning in info.get("warnings") or []:
            detail += f" / {warning}"
        rows.append(_p12_row("브리지 번들", platform, installed=ok, status="정상" if ok else ("해시 불일치" if mismatched else "번들 없음"),
                             detail=detail))
    if cfg is not None:
        rows.append(_frida_server_row(cfg, platform))
        rows.append(_hook_scripts_row(cfg, platform))
    mitmdump = shutil.which("mitmdump")
    rows.append(_p12_row("mitmdump", platform, installed=bool(mitmdump), status="설치" if mitmdump else "미설치", detail=mitmdump or ""))
    if cfg is not None:
        traffic = cfg.traffic
        listen = getattr(traffic, "proxy_listen", "127.0.0.1:8080")
        if not traffic.enabled:
            rows.append(_p12_row("프록시 리스너", platform, installed=True, status="비활성 (traffic.enabled: false)", detail=listen))
        else:
            ok, why = _listener_open(traffic.listen_host, traffic.listen_port)
            rows.append(_p12_row("프록시 리스너", platform, installed=ok, status="수신 중" if ok else "미수신",
                                 detail=listen if ok else f"{listen}: {why}", hint_vars={"listen": listen}))
        if platform == "android":
            rows.extend(_android_proxy_rows(cfg))
    rows.append(_p12_row("iOS 프록시·CA 안내", "ios", installed=True, status="수동",
                         detail=P12_DOCTOR_HINTS["iOS 프록시·CA 안내"]))
    if cfg is not None:
        rows.append(_traffic_ingest_row(cfg, platform))
    return rows


def _frida_server_row(cfg: ProjectConfig, platform: str) -> dict[str, Any]:
    if not cfg.hooks.enabled:
        return _p12_row("frida-server (기기)", platform, installed=True, status="비활성 (hooks.enabled: false)",
                        detail="후킹 서비스 사용 시 기기 frida-server 도달성 확인")
    try:
        from .hooks.doctor import probe_frida
    except ImportError as e:
        return _p12_row("frida-server (기기)", platform, installed=False, status="확인 불가", detail=f"{HOOKS_PACKAGE_MISSING} ({e})")
    try:
        probe = probe_frida(cfg.target, cfg)
    except Exception as e:  # noqa: BLE001 - doctor 는 진단 결과만 보여 준다
        return _p12_row("frida-server (기기)", platform, installed=False, status="확인 불가", detail=f"{type(e).__name__}: {e}")
    reachable = bool(probe.get("installed")) and bool(probe.get("device_reachable"))
    match = str(probe.get("match") or "미확인")
    installed = reachable and match != "불일치"
    status = "도달" if reachable else ("frida 미설치" if not probe.get("installed") else "미도달")
    if reachable and match == "불일치":
        status = "버전 불일치"
    detail = str(probe.get("detail") or "")
    if probe.get("error"):
        error_ko = _frida_probe_error_ko(str(probe["error"]), cfg.target.device)
        detail = f"{detail} / {error_ko}" if detail else error_ko
    version = probe.get("host_version") or "17.x"
    return _p12_row("frida-server (기기)", platform, installed=installed, status=status, detail=detail,
                    hint_vars={"ver": version, "abi": "arm64"})


def _frida_probe_error_ko(text: str, device: Any) -> str:
    """probe_frida 의 error('예외이름: 메시지') → hooks.service.diagnose 의 한국어 진단 (대응 문구가 없으면 원문).
    diagnose 는 예외 클래스 이름으로 판별하므로 같은 이름의 대역 예외를 만들어 넘긴다."""
    name, sep, message = str(text).partition(": ")
    if not sep or not name.isidentifier():
        return str(text)
    try:
        from .hooks.service import diagnose
    except ImportError:
        return str(text)
    try:
        ko = diagnose(type(name, (Exception,), {})(message), device_id=device)
    except Exception:  # noqa: BLE001 - 진단 실패는 원문 유지
        return str(text)
    return ko if ko and not ko.startswith("후킹 서비스 오류") else str(text)


def _hook_scripts_row(cfg: ProjectConfig, platform: str) -> dict[str, Any]:
    try:
        from .hooks.scripts import builtin_catalog, scan_scripts
    except ImportError as e:
        return _p12_row("후킹 스크립트", platform, installed=False, status="확인 불가", detail=f"{HOOKS_PACKAGE_MISSING} ({e})")
    issues: dict[str, list[Any]] = {}
    builtins = [m for m in builtin_catalog(issues_out=issues) if m.applies_to(platform)]
    _seed_demo_scripts(cfg)
    scripts_dir = getattr(cfg.hooks, "scripts_dir", None)
    project = scan_scripts(scripts_dir, issues_out=issues) if scripts_dir else []
    errors = sum(1 for path in issues for i in issues[path] if getattr(i, "level", "") == "error")
    dir_ok = bool(scripts_dir) and Path(scripts_dir).is_dir()
    detail = f"내장 {len(builtins)}, 프로젝트 {len(project)}, 오류 {errors}"
    if not dir_ok:
        detail += f" / 디렉터리 없음: {scripts_dir} (xraygun hooks init)"
    ok = errors == 0 and (dir_ok or not cfg.hooks.enabled)
    return _p12_row("후킹 스크립트", platform, installed=ok, status="정상" if ok else ("오류" if errors else "디렉터리 없음"), detail=detail)


def _android_proxy_rows(cfg: ProjectConfig) -> list[dict[str, Any]]:
    """Android 프로젝트의 기기 프록시·프록시 CA 신뢰 행 (traffic.enabled 일 때만 기기에 질의)."""
    rows: list[dict[str, Any]] = []
    traffic = cfg.traffic
    host, port = traffic.listen_host, traffic.listen_port
    hint_vars = {"port": port, "host": host}
    if not traffic.enabled:
        rows.append(_p12_row("기기 프록시", "android", installed=True, status="비활성 (traffic.enabled: false)"))
        rows.append(_p12_row("프록시 CA 신뢰", "android", installed=True, status="비활성 (traffic.enabled: false)"))
        return rows
    try:
        from . import deviceproxy
    except ImportError as e:
        detail = f"{DEVICEPROXY_MISSING} ({e})"
        rows.append(_p12_row("기기 프록시", "android", installed=False, status="확인 불가", detail=detail, hint_vars=hint_vars))
        rows.append(_p12_row("프록시 CA 신뢰", "android", installed=False, status="확인 불가", detail=detail))
        return rows
    adb = _project_adb(cfg)
    ok, why = adb.available()
    if not ok:
        rows.append(_p12_row("기기 프록시", "android", installed=False, status="기기 미연결", detail=why, hint_vars=hint_vars))
        rows.append(_p12_row("프록시 CA 신뢰", "android", installed=False, status="기기 미연결", detail=why))
        return rows
    try:
        status = deviceproxy.android_proxy_status(adb)
    except Exception as e:  # noqa: BLE001
        rows.append(_p12_row("기기 프록시", "android", installed=False, status="확인 불가", detail=f"{type(e).__name__}: {e}", hint_vars=hint_vars))
    else:
        configured = bool(status.get("global_proxy"))
        rows.append(_p12_row("기기 프록시", "android", installed=configured, status="설정됨" if configured else "미설정",
                             detail=" / ".join(status.get("lines") or []), hint_vars=hint_vars))
    ca_path = _resolve_ca_file(cfg)
    if ca_path is None:
        rows.append(_p12_row("프록시 CA 신뢰", "android", installed=False, status="CA 파일 미지정", detail=CA_FILE_REQUIRED))
        return rows
    try:
        identity = deviceproxy.ca_identity(ca_path)
        check = deviceproxy.android_ca_check(adb, identity, state=deviceproxy.load_device_state(_evidence_dir(cfg)))
    except Exception as e:  # noqa: BLE001
        rows.append(_p12_row("프록시 CA 신뢰", "android", installed=False, status="확인 불가", detail=f"{type(e).__name__}: {e}"))
        return rows
    trust = str(check.get("ca_trust") or "unknown")
    label = {"system": f"시스템({check.get('effective_dir')})", "user": "사용자", "none": "미설치", "unknown": "확인 불가"}[trust]
    lines = _name_session_server(cfg, check.get("lines") or [])
    # 표에는 판정 줄만 (저장소별 확인 줄 전체는 표 아래 '상세' 블록과 --json 의 lines 에)
    verdict = next((line for line in lines if line.startswith("CA 신뢰 판정")), lines[-1] if lines else "")
    verdict = verdict.split(" → ", 1)[0]            # 조치 부분(세션 기록 명령)은 상세 블록에만
    rows.append(_p12_row("프록시 CA 신뢰", "android", installed=trust in ("system", "user"), status=label,
                         detail=_one_line(f"hash {identity.hash} / {verdict}" if verdict else f"hash {identity.hash}", DOCTOR_DETAIL_LIMIT),
                         lines=lines))
    return rows


DOCTOR_DETAIL_LIMIT = 220                   # doctor 표의 상세 열 한 줄 상한 (초과분은 '…', 전체는 상세 블록·--json)


def _traffic_ingest_row(cfg: ProjectConfig, platform: str) -> dict[str, Any]:
    traffic = cfg.traffic
    if not traffic.enabled:
        # 꺼 둔 서비스는 미설치가 아니다 (프록시 리스너·기기 프록시·frida-server 행과 같은 표기, 미설치 집계에서 제외)
        return _p12_row("트래픽 수신", platform, installed=True, status="비활성 (traffic.enabled: false)",
                        detail="traffic.enabled: true 설정 시 POST /api/flows 수신")
    status = "활성 (토큰 설정)" if traffic.ingest_token else "활성 (127.0.0.1 전용)"
    if traffic.allow_remote_ingest:
        status = "활성 (토큰 설정, 루프백 외 피어 허용)"
    count, active = _active_session_from_file(_evidence_dir(cfg))
    detail = f"활성 세션 {active}" if active else (f"세션 {count}개, 활성 세션 없음" if count else "세션 기록 없음")
    detail += f" / 리스너 {traffic.proxy_listen} ({transport_label(traffic.transport, platform)})"
    return _p12_row("트래픽 수신", platform, installed=True, status=status, detail=detail)


def _device_user_row(backend: Any, target: Any) -> dict[str, Any]:
    """doctor 행: 기기 사용자 프로필(pm list users)과 점검 대상 사용자(target.extra.user)."""
    from .checks.adb import AdbError, android_user, list_users

    try:
        configured = android_user(target)
        user_note = f"대상 사용자 {configured} (target.extra.user)" if configured is not None else "대상 사용자 미지정 → 설치 사용자 자동 탐지"
        problem = ""
    except ValueError as e:
        configured, user_note, problem = None, str(e), str(e)
    try:
        raw = backend.shell("pm list users 2>/dev/null")
    except AdbError as e:
        raw = ""
        problem = problem or f"pm list users 조회 실패: {str(e)[:80]}"
    users = [(int(m.group(1)), m.group(2)) for m in re.finditer(r"UserInfo\{(\d+):([^:}]*)", raw)]
    listed = ", ".join(f"{uid}({name or '-'})" for uid, name in users) if users else "조회 불가"
    ids = list_users(backend) if users else []
    if configured is not None and ids and configured not in ids:
        problem = problem or f"target.extra.user={configured} 가 기기 사용자 목록에 없음"
    return {"component": "기기 사용자", "purpose": "기기 사용자 프로필(pm list users)과 점검 대상 사용자", "platform": "android",
            "installed": not problem, "status": f"사용자 {len(users)}개" if users else "확인 불가",
            "detail": f"{listed} / {user_note}", "hint": f"{problem} → {DEVICE_USER_HINT}" if problem else ""}


def cmd_doctor(args: argparse.Namespace, io: IO) -> int:
    cfg: ProjectConfig | None = None
    explicit = bool(getattr(args, "project", None) or getattr(args, "demo", None))
    if explicit or Path(DEFAULT_PROJECT_FILE).exists():
        try:
            cfg = _load_cfg(args)
        except CliError:
            if explicit:
                raise
    rows = doctor_rows(cfg)
    from . import devices
    found = devices.scan(cfg.target if cfg else None)
    if args.json:
        io.json({"project": cfg.to_dict() if cfg else None, "rows": rows, "devices": found})
        return 0
    title = "진단 환경 점검"
    if cfg:
        title += f" - 프로젝트 {cfg.name} ({cfg.target.platform} {cfg.target.package or '-'})"
    # 경로/상세 열은 값이 하나라도 있을 때만 두고, 조치는 같은 안내를 묶어 표 아래에 한 번씩만 적는다
    # (libimobiledevice 계열 4개 도구가 같은 긴 안내를 반복해 120열 터미널에서 행이 여러 줄로 접히는 문제 방지)
    show_detail = any(r["detail"] for r in rows)
    headers = ["구성 요소", "용도", "플랫폼", "상태"] + (["경로 / 상세"] if show_detail else [])
    table = _table(title, *headers)
    table.columns[0].no_wrap = True
    for r in rows:
        style = "" if r["installed"] else ("dim" if cfg is None or r["platform"] != cfg.target.platform else "bold")
        cells = [r["component"], r["purpose"], r["platform"], Text(r["status"], style=style)]
        if show_detail:
            cells.append(r["detail"])
        table.add_row(*cells)
    io.table(table)
    detailed = [r for r in rows if r.get("lines")]
    if detailed:
        io.say("상세", style="bold")
        for r in detailed:
            for line in r["lines"]:
                io.say(f"  {r['component']}: {line}", soft_wrap=True)
    missing = [r["component"] for r in rows if not r["installed"]]
    inactive = [r["component"] for r in rows if str(r.get("status") or "").startswith("비활성")]
    io.say(f"연결된 기기 {len(found['devices'])}대 (자세히: xraygun devices)", style="bold")
    for d in found["devices"]:
        io.say(f"  {devices.summary(d)}", soft_wrap=True)
    for line in [p["message"] for p in found["problems"]] + found["hints"] + [d["message"] for d in found["devices"] if d["message"]]:
        io.say(f"  {line}", soft_wrap=True)
    if cfg is None:
        io.say("점검 대상 기기의 사용자, 프록시, 후킹 상태는 프로젝트 설정(-p FILE 또는 --demo)이 있을 때 점검")
    io.say(IOS_TOOLS_PLATFORM_NOTE)
    if inactive:
        io.say(f"비활성 {len(inactive)}건: {', '.join(inactive)} → hooks.enabled / traffic.enabled 설정으로 활성화 (미설치 집계 제외)")
    if missing:
        io.say(f"미설치/미연결 {len(missing)}건: {', '.join(missing)} → 해당 플랫폼 점검에 필요한 항목만 조치")
        grouped: dict[str, list[str]] = {}
        for r in rows:
            if r["hint"]:
                grouped.setdefault(r["hint"], []).append(r["component"])
        io.say("조치", style="bold")
        for hint, components in grouped.items():
            io.say(f"  {', '.join(components)}: {hint}")
    else:
        io.say("모든 구성 요소 설치 및 연결 확인")
    return 0


# --------------------------------------------------------------------------- 후킹·트래픽 공통 보조

def _has_project(args: argparse.Namespace) -> bool:
    return bool(getattr(args, "project", None) or getattr(args, "demo", None) or Path(DEFAULT_PROJECT_FILE).exists())


def _optional_cfg(args: argparse.Namespace) -> ProjectConfig | None:
    """프로젝트 설정이 지정되었거나 기본 파일이 있으면 로드, 아니면 None (프로젝트 없이도 되는 명령용)."""
    return _load_cfg(args) if _has_project(args) else None


def _hooks_scripts_module() -> Any:
    try:
        from .hooks import scripts as module
    except ImportError as e:
        raise CliError(f"{HOOKS_PACKAGE_MISSING} ({e})") from e
    return module


def _seed_demo_scripts(cfg: ProjectConfig | None) -> None:
    """내장 시뮬레이션 프로젝트(--demo): 서버의 make_hooks 처럼 custom_demo.js 를 작업 디렉터리의 hooks/ 에 둔다. 오프라인 hooks list·lint 와
    doctor 가 serve --demo 실행 여부와 무관하게 서버와 같은 스크립트 목록을 본다 (패키지 디렉터리는 읽기 전용, 같은 내용이면 복사 생략).
    사용자 프로젝트의 hooks/ 에는 조회 명령이 파일을 만들지 않는다 (device: demo 여도 서버 시작 때 make_hooks 만 복사)."""
    if cfg is None or not getattr(cfg, "demo", False) or getattr(cfg.target, "device", None) != "demo" \
            or not getattr(cfg.hooks, "enabled", False):
        return
    try:
        from .hooks.demo import copy_demo_custom_script
    except ImportError:
        return
    copy_demo_custom_script(getattr(cfg.hooks, "scripts_dir", None))


def _deviceproxy_module() -> Any:
    try:
        from . import deviceproxy as module
    except ImportError as e:
        raise CliError(f"{DEVICEPROXY_MISSING} ({e})") from e
    return module


def _parse_items(text: str | None) -> list[str]:
    items = [t.strip().upper() for t in str(text or "").replace(";", ",").split(",") if t.strip()]
    bad = [i for i in items if not HOOK_ITEM_RX.match(i)]
    if bad:
        raise CliError(f"items 형식 오류: {', '.join(bad)} (예: STORAGE-01, CRYPTO-01)")
    return items


def _parse_params(pairs: Sequence[str] | None) -> dict[str, Any]:
    """--param k=v 목록 → 사전. 값은 JSON 으로 해석되면 그 값(숫자·불리언·목록), 아니면 문자열."""
    out: dict[str, Any] = {}
    for pair in pairs or []:
        key, sep, value = str(pair).partition("=")
        if not sep or not key.strip():
            raise CliError(f"--param 형식 오류: {pair} (k=v)")
        try:
            out[key.strip()] = json.loads(value)
        except ValueError:
            out[key.strip()] = value
    return out


def _verify_label(issues: Sequence[Any]) -> str:
    errors = sum(1 for i in issues if getattr(i, "level", None) == "error")
    warnings = sum(1 for i in issues if getattr(i, "level", None) == "warning")
    if errors:
        return f"오류 {errors}"
    if warnings:
        return f"경고 {warnings}"
    return "정상"


def _compile_checker() -> tuple[Any, str | None, Any]:
    """frida 가 있으면 (RealFridaDriver.compile_check_sync, 호스트 버전, 드라이버), 없으면 (None, None, None) → lint 가 정규식 검사만 수행.
    드라이버는 호출자가 검사를 마친 뒤 `_close_checker` 로 닫는다 (lint 전용 frida.attach(0) 시스템 세션 해제)."""
    try:
        from .hooks.driver import FridaUnavailable, RealFridaDriver
    except ImportError:
        return None, None, None
    try:
        driver = RealFridaDriver()
    except FridaUnavailable:
        return None, None, None
    return driver.compile_check_sync, driver.version(), driver


def _close_checker(driver: Any) -> None:
    """_compile_checker 가 만든 드라이버의 lint 세션을 닫는다 (RealFridaDriver.close; 닫기 실패는 무시)."""
    if driver is None:
        return
    try:
        driver.close()
    except Exception:  # noqa: BLE001
        pass


def _rel_to(cfg: ProjectConfig | None, path: Path) -> str:
    if cfg is None:
        return str(path)
    try:
        return str(path.resolve().relative_to(cfg.base_dir.resolve()))
    except (ValueError, OSError):
        return str(path)


def _scripts_dir(cfg: ProjectConfig | None) -> Path:
    if cfg is not None and getattr(cfg.hooks, "scripts_dir", None):
        return Path(cfg.hooks.scripts_dir)
    return Path("hooks")


def _print_lines(io: IO, lines: Sequence[str], *, soft_wrap: bool = False) -> None:
    for line in lines:
        io.say(line, soft_wrap=soft_wrap)


def _adb_backend(cfg: ProjectConfig) -> Any:
    adb = _project_adb(cfg)
    ok, why = adb.available()
    if not ok:
        raise CliError(f"adb 사용 불가: {why}")
    return adb


def _android_only(args: argparse.Namespace) -> tuple[ProjectConfig, Any]:
    """Android 프로젝트 설정과 adb 백엔드. iOS 프로젝트는 CLI 설정 미지원 안내로 거부한다."""
    cfg = _load_cfg(args)
    if cfg.target.platform != "android":
        raise CliError(IOS_CLI_UNSUPPORTED)
    return cfg, _adb_backend(cfg)


def _ca_identity_for(cfg: ProjectConfig | None, explicit: str | None) -> tuple[Any, Path]:
    dp = _deviceproxy_module()
    path = _resolve_ca_file(cfg, explicit)
    if path is None:
        raise CliError(CA_FILE_REQUIRED)
    try:
        return dp.ca_identity(path), path
    except ValueError as e:
        raise CliError(str(e)) from e


# --------------------------------------------------------------------------- 명령: hooks (후킹)

def cmd_hooks_init(args: argparse.Namespace, io: IO) -> int:
    cfg = _optional_cfg(args)
    if cfg is not None and cfg.demo:
        raise CliError("hooks init 은 프로젝트 설정 파일(-p FILE)에서 사용 (시뮬레이션 프로젝트는 임시 디렉터리를 자동 생성)")
    directory = _scripts_dir(cfg)
    _init_hooks_dir(directory, io)
    if cfg is None:
        io.say(f"프로젝트 설정 없음 → 현재 디렉터리 기준 {directory} 생성 (xraygun.yaml 의 hooks.scripts_dir 와 일치시킬 것)")
    return 0


def _catalogue_for_list(args: argparse.Namespace, cfg: ProjectConfig | None) -> tuple[list[Any], dict[str, list[Any]], set[str]]:
    """hooks list 의 (스크립트 메타 목록, 경로별 머리말 이슈, hooks.disabled 이름)."""
    mod = _hooks_scripts_module()
    if not args.builtin:
        _seed_demo_scripts(cfg)
    platform = cfg.target.platform if cfg is not None else None
    issues: dict[str, list[Any]] = {}
    builtins = mod.builtin_catalog(issues_out=issues)
    if platform and not args.builtin:
        builtins = [m for m in builtins if m.applies_to(platform)]
    project = [] if (args.builtin or cfg is None) else mod.scan_scripts(cfg.hooks.scripts_dir, issues_out=issues)
    by_name = {m.name: m for m in builtins}
    for meta in project:
        by_name[meta.name] = meta                       # 같은 이름의 프로젝트 스크립트가 내장을 대체
    metas = sorted(by_name.values(), key=lambda m: (m.origin != "builtin", m.name))
    disabled = set(cfg.hooks.disabled) if cfg is not None else set()
    return metas, issues, disabled


def cmd_hooks_list(args: argparse.Namespace, io: IO) -> int:
    cfg = _optional_cfg(args)
    metas, issues, disabled = _catalogue_for_list(args, cfg)
    rows = []
    for meta in metas:
        meta_issues = issues.get(meta.path, [])
        inactive = meta.disabled or meta.name in disabled
        reason = meta.disabled_reason if meta.disabled else ("hooks.disabled" if meta.name in disabled else None)
        rows.append({**meta.to_dict(), "lint": {"errors": sum(1 for i in meta_issues if i.level == "error"),
                                                "warnings": sum(1 for i in meta_issues if i.level == "warning")},
                     "verify": _verify_label(meta_issues), "inactive": inactive, "inactive_reason": reason})
    if args.json:
        io.json(rows)
        return 0
    title = "후킹 스크립트" + (" (내장 전체)" if args.builtin else (f" ({cfg.target.platform})" if cfg is not None else ""))
    table = _table(title, "이름", "출처", "모드", "플랫폼", "항목", "autorun", "검증")
    table.columns[0].no_wrap = True
    for r in rows:
        verify = r["verify"] + (f" / 비활성 ({r['inactive_reason']})" if r["inactive"] else "")
        table.add_row(r["name"], HOOK_ORIGIN_KO.get(r["origin"], r["origin"]), HOOK_MODE_KO.get(r["mode"], r["mode"]),
                      ", ".join(r["platforms"]), ", ".join(r["items"]) or "-", "예" if r["autorun"] else "아니오", verify)
    io.table(table)
    builtin_count = sum(1 for r in rows if r["origin"] == "builtin")
    project_count = sum(1 for r in rows if r["origin"] == "project")
    inactive_count = sum(1 for r in rows if r["inactive"])
    io.say(f"후킹 스크립트 {len(rows)}개 (내장 {builtin_count}, 프로젝트 {project_count}, 비활성 {inactive_count})")
    if cfg is not None and not args.builtin:
        io.say(f"프로젝트 스크립트 디렉터리: {cfg.hooks.scripts_dir} (내장 전체 목록: xraygun hooks list --builtin)", soft_wrap=True)
    return 0


def _lint_targets(args: argparse.Namespace, cfg: ProjectConfig | None, mod: Any) -> list[tuple[str, Path]]:
    targets: list[tuple[str, Path]] = []
    for f in args.files or []:
        p = Path(f)
        if not p.is_file():
            raise CliError(f"스크립트 파일 없음: {p}")
        targets.append(("project", p))
    if not args.files:
        _seed_demo_scripts(cfg)
        targets += [("project", Path(m.path)) for m in mod.scan_scripts(str(_scripts_dir(cfg))) if not m.disabled]
        if args.builtin:
            targets += [("builtin", Path(m.path)) for m in mod.builtin_catalog()]
    return targets


def cmd_hooks_lint(args: argparse.Namespace, io: IO) -> int:
    mod = _hooks_scripts_module()
    cfg = _optional_cfg(args)
    targets = _lint_targets(args, cfg, mod)
    if not targets:
        where = cfg.hooks.scripts_dir if cfg is not None else "hooks"
        io.say(f"검사할 스크립트 없음 ({where}) → xraygun hooks new NAME 또는 파일 경로 지정 (내장 포함: --builtin)", soft_wrap=True)
        return 0
    known_items = None
    if cfg is not None:
        try:
            known_items = {it.id for it in _load_checklist(cfg.checklist).items}
        except CliError:
            known_items = None
    compile_check, host_version, checker = _compile_checker()
    results = []
    try:
        for origin, path in targets:
            meta, header_issues = mod.load_script_file(path, origin=origin)
            issues = list(header_issues)
            seen = {(i.level, i.line, i.message) for i in issues}
            for issue in mod.lint_script(path, origin=origin, compile_check=compile_check, known_items=known_items, host_version=host_version,
                                         meta=meta):
                if (issue.level, issue.line, issue.message) not in seen:
                    issues.append(issue)
                    seen.add((issue.level, issue.line, issue.message))
            results.append(mod.lint_result(meta, issues))
    finally:
        _close_checker(checker)
    if args.json:
        io.json([r.to_dict() for r in results])
    else:
        level_ko = {"error": "오류", "warning": "경고", "info": "정보"}
        skip_prefix = str(getattr(mod, "SKIPPED_SYNTAX_PREFIX", "구문 검사 생략"))
        for r in results:
            # frida 가 없으면 스크립트마다 붙는 '구문 검사 생략' 경고는 아래 공통 안내 한 줄로 갈음한다 (--json 결과에는 그대로 남는다)
            shown = [i for i in r.issues if compile_check is not None or not str(i.message).startswith(skip_prefix)]
            if not shown:
                io.say(f"{r.name}: 정상")
                continue
            for issue in shown:
                line = issue.line if issue.line is not None else "-"
                io.say(f"{r.name}:{line}: {level_ko.get(issue.level, issue.level)}: {issue.message}",
                       style="bold" if issue.level == "error" else None)
        if compile_check is None:
            io.say("구문 검사 생략 (frida 미설치 또는 frida.attach(0) 불가) → 정규식 검사만 수행")
    failed = sum(1 for r in results if not r.ok)
    if not args.json:
        io.say(f"검사 {len(results)}개: 오류 {failed}개" + (" → 수정 후 재검사" if failed else ""))
        if not args.builtin and not args.files:
            # 기본 대상은 프로젝트 hooks/ 뿐: 내장 카탈로그(59개)는 --builtin 으로만 검사한다 (프로젝트 스크립트 검증이 목적이므로)
            io.say(f"내장 스크립트 {len(mod.builtin_catalog())}개는 검사 대상 아님 → 포함 검사: xraygun hooks lint --builtin")
    return 1 if failed else 0


def cmd_hooks_new(args: argparse.Namespace, io: IO) -> int:
    mod = _hooks_scripts_module()
    cfg = _optional_cfg(args)
    items = _parse_items(args.items)
    platforms = ("android", "ios") if args.platform in (None, "both") else (args.platform,)
    try:
        text = mod.render_template(args.template, name=args.name, platforms=platforms, items=items, mode=args.mode)
    except (ValueError, KeyError) as e:
        raise CliError(str(e)) from e
    except OSError as e:
        raise CliError(f"템플릿 읽기 실패: {e}") from e
    directory = _scripts_dir(cfg)
    path = directory / f"{args.name}.js"
    if path.exists():
        raise CliError(f"스크립트 파일 이미 존재: {path} → 다른 이름 지정 또는 기존 파일 편집")
    try:
        directory.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    except OSError as e:
        raise CliError(f"스크립트 생성 실패: {path}: {e}") from e
    io.say(f"스크립트 생성: {_rel_to(cfg, path)} → 머리말 items 와 훅 대상 수정 후 xraygun hooks lint", soft_wrap=True)
    return 0


class _CliBridge:
    """xraygun hooks run 의 최소 EngineBridge (§4.9 표면): 로그·이벤트는 즉시 출력하고 trigger/publish 는 기록만 한다."""

    def __init__(self, cfg: ProjectConfig, checklist: Checklist, io: IO, *, quiet: bool = False) -> None:
        self.target = cfg.target
        self.evidence_dir = _evidence_dir(cfg)
        self.state_path = cfg.state_path            # 오래된 세션 정리 때 항목이 참조하는 세션을 보존한다
        self.platform = cfg.target.platform
        self.items = checklist.by_id()
        self.device_connected = True
        self.io = io
        self.quiet = quiet
        self.logs: list[tuple[str, str, str | None, str | None]] = []
        self.published: list[dict[str, Any]] = []
        self.triggers: list[tuple[str, set[str], str]] = []
        self.reachable_changes: list[bool] = []
        self.event_lines: list[str] = []
        self.stop_from: int | None = None           # 서비스 종료를 시작한 시점의 로그 위치

    def mark_stop(self) -> None:
        if self.stop_from is None:
            self.stop_from = len(self.logs)

    @property
    def loop(self) -> asyncio.AbstractEventLoop | None:
        try:
            return asyncio.get_running_loop()
        except RuntimeError:
            return None

    @property
    def states(self) -> dict[str, Any]:
        return {}

    async def log(self, msg: str, level: str = "info", item_id: str | None = None, category: str | None = None) -> None:
        self.logs.append((level, msg, item_id, category))
        if not self.quiet:
            self.io.say(f"[{datetime.now().strftime('%H:%M:%S')}] {level.upper():<5} {msg}",
                        style=STATUS_STYLE["fail"] if level == "fail" else "bold" if level == "error" else None)

    async def publish(self, event: dict[str, Any]) -> None:
        self.published.append(event)
        if event.get("type") == "hook_events":
            for ev in event.get("events") or []:
                if isinstance(ev, dict):
                    line = hook_event_line(ev)
                    self.event_lines.append(line)
                    if not self.quiet:
                        self.io.say(line)

    def trigger_checks(self, item_id: str, names: Any, by: str = "hook") -> None:
        self.triggers.append((item_id, set(names), by))

    def hooks_reachable_changed(self, reachable: bool) -> None:
        self.reachable_changes.append(bool(reachable))

    def is_locked(self, item_id: str) -> bool:
        return False

    def item_status(self, item_id: str) -> str:
        return "pending" if item_id in self.items else ""

    def run_in_thread(self, fn: Any, *args: Any) -> Any:
        return asyncio.to_thread(fn, *args)

    def _specs(self, prefix: str) -> dict[str, list[Any]]:
        out: dict[str, list[Any]] = {}
        for iid, item in self.items.items():
            if self.platform not in item.platform:
                continue
            specs = [s for s in item.checks if s.name.startswith(prefix)]
            if specs:
                out[iid] = specs
        return out

    def hook_specs(self) -> dict[str, list[Any]]:
        return self._specs("hook.")

    def flow_specs(self) -> dict[str, list[Any]]:
        return self._specs("flow.")

    def active_bypass(self) -> list[str]:
        return []

    def ca_trust(self) -> str:
        return "unknown"

    def hook_session_id(self) -> str | None:
        return None

    def hook_skew_ms(self) -> int | None:
        return None


def _scripts_loading(status: dict[str, Any]) -> bool:
    """부착은 끝났고 스크립트를 순차 적용 중인 상태: connecting 이면서 attached_at 이 있다 (서비스는 hooks.load_budget 까지 기다린 뒤
    남은 스크립트를 백그라운드로 넘기고 attached 로 바꾼다)."""
    return str(status.get("state") or "") == "connecting" and bool(status.get("attached_at"))


def _script_load_counts(status: dict[str, Any]) -> tuple[int, int]:
    """(적용 완료 수, 적용 대상 수): loaded 와 아직 loading/pending 인 autorun 스크립트."""
    scripts = [s for s in (status.get("scripts") or []) if isinstance(s, dict)]
    loaded = sum(1 for s in scripts if s.get("state") == "loaded")
    pending = sum(1 for s in scripts if s.get("state") in ("loading", "pending") and s.get("autorun"))
    return loaded, loaded + pending


@contextlib.contextmanager
def _signals_cancel_current_task() -> Iterator[list[int]]:
    """실행 중인 비동기 작업을 SIGINT·SIGTERM 이 취소하게 한다 (받은 신호 번호 목록을 돌려준다). 기본 처리로는 SIGTERM 이 정리 없이 프로세스를
    끝내고, Python 3.10 의 Ctrl-C 는 모든 작업을 한꺼번에 취소해 서비스 stop() 이 앱을 재개할 틈이 없다. 첫 신호 뒤에는 기본 처리로 바꿔
    정리 중 다시 누른 Ctrl-C 로 바로 끝낼 수 있고, 끝나면 원래 처리기를 되돌린다. 무시하도록 지정된 신호(셸의 배경 실행)는 그대로 둔다.
    주 스레드가 아니면 아무것도 하지 않는다."""
    loop, task = asyncio.get_running_loop(), asyncio.current_task()
    received: list[int] = []
    previous: dict[int, Any] = {}
    default = {signal.SIGINT: signal.default_int_handler, signal.SIGTERM: signal.SIG_DFL}

    def interrupt(signum: int) -> None:
        if received:
            return
        received.append(int(signum))
        for number in previous:
            _reset(number, default[number])
        if task is not None:
            task.cancel()

    def _reset(signum: int, handler: Any) -> None:
        with contextlib.suppress(NotImplementedError, ValueError, RuntimeError):
            loop.remove_signal_handler(signum)
        with contextlib.suppress(ValueError, OSError, TypeError):
            signal.signal(signum, handler)

    if threading.current_thread() is threading.main_thread():
        for signum in (signal.SIGINT, signal.SIGTERM):
            before = signal.getsignal(signum)
            if before is None or before == signal.SIG_IGN:
                continue
            try:
                loop.add_signal_handler(signum, interrupt, signum)
            except (NotImplementedError, ValueError, RuntimeError):      # Windows 이벤트 루프: 신호를 루프로 넘겨 같은 처리를 한다
                try:
                    signal.signal(signum, lambda number, _frame: loop.call_soon_threadsafe(interrupt, number))
                except (ValueError, OSError):
                    continue
            previous[signum] = before
    try:
        yield received
    finally:
        for signum, before in previous.items():
            _reset(signum, before)


async def _hooks_run_guarded(svc: Any, bridge: _CliBridge, **kw: Any) -> dict[str, Any]:
    """_hooks_run_async + 중단 처리: 신호로 취소되면 서비스를 정상 종료(일시 정지된 앱 재개, 스크립트 해제, 증적 기록)한 뒤 {"signal": 번호} 를
    돌려준다."""
    with _signals_cancel_current_task() as received:
        try:
            return await _hooks_run_async(svc, bridge, **kw)
        except asyncio.CancelledError:
            bridge.mark_stop()
            try:
                await asyncio.wait_for(svc.stop(), HOOKS_RUN_STOP_TIMEOUT)
            except asyncio.TimeoutError:
                kw["io"].warn(f"후킹 서비스 종료 시간 초과 ({HOOKS_RUN_STOP_TIMEOUT:.0f}초) → 강제 진행")
            except Exception as e:  # noqa: BLE001 - 정리 실패가 중단을 막지 않는다
                kw["io"].warn(f"후킹 서비스 종료 오류: {type(e).__name__}: {e}")
            if not received:
                raise
            return {"signal": received[0]}


async def _hooks_run_async(svc: Any, bridge: _CliBridge, *, duration: float, scripts: Sequence[str], wait_timeout: float, io: IO,
                           quiet: bool, sleep: Callable[[float], Any] = asyncio.sleep,
                           clock: Callable[[], float] = time.monotonic, load_budget: float = 0.0) -> dict[str, Any]:
    """서비스 run → 부착 대기 → (--script 적용) → duration 동안 관찰 → stop. 반환: {"attached", "status", "errors"}.

    부착 대기 기한(wait_timeout = device_timeout + attach_timeout + 5)은 스크립트 적용 시간을 포함하지 않는다: 부착 뒤 순차 적용이
    시작되면(connecting + attached_at) 기한을 load_budget + 5 초로 한 번 늘린다. 느린 init 으로도 부착 자체는 성공한 것이므로
    그래도 끝나지 않으면 '부착 실패' 가 아니라 '스크립트 적용 미완료' 로 보고한다."""
    task = asyncio.create_task(svc.run(bridge))
    errors: list[str] = []
    attached = False
    deadline = clock() + wait_timeout
    extended = False
    while clock() < deadline and not task.done():
        status = svc.status()
        state = status.get("state")
        if state in ("attached", "spawned"):
            attached = True
            break
        if state == "error":
            break
        if not extended and _scripts_loading(status):
            deadline = clock() + max(float(load_budget), 0.0) + 5.0
            extended = True
        await sleep(HOOKS_RUN_POLL)
    status = svc.status()
    if attached:
        if not quiet:
            io.say(f"부착됨 pid {status.get('pid') or '-'} ({status.get('process') or '-'})", style="bold")
        for ref in scripts:
            try:
                await svc.command("load", script=ref)
            except Exception as e:  # noqa: BLE001 - 거부 사유를 모아 출력
                detail = getattr(e, "detail", None) or str(e)
                errors.append(f"{ref}: {detail}")
                if not quiet:
                    io.error(f"스크립트 적용 실패 {ref}: {detail}")
        end = clock() + duration
        while clock() < end and not task.done():
            await sleep(min(HOOKS_RUN_POLL, max(0.0, end - clock())))
    elif _scripts_loading(status):
        loaded, total = _script_load_counts(status)
        errors.append(f"스크립트 적용 미완료 ({loaded}/{total}, 예산 {int(load_budget)}초 초과) → hooks.load_budget 상향 또는 스크립트 init 단축")
    else:
        errors.append(f"부착 실패: {status.get('state_ko') or status.get('state')} ({status.get('diagnostic') or status.get('detail') or '-'})")
    observed = svc.status().get("state_ko")                 # 서비스를 멈추면 '미부착' 이 되므로 관찰을 끝낸 때의 상태를 표 제목에 쓴다
    bridge.mark_stop()
    try:
        await svc.stop()
    except Exception as e:  # noqa: BLE001
        errors.append(f"서비스 종료 오류: {type(e).__name__}: {e}")
    if not task.done():
        try:
            await asyncio.wait_for(task, 10)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            task.cancel()
        except Exception as e:  # noqa: BLE001
            errors.append(f"서비스 오류: {type(e).__name__}: {e}")
    else:
        exc = task.exception() if not task.cancelled() else None
        if exc is not None:
            errors.append(f"서비스 오류: {type(exc).__name__}: {exc}")
    return {"attached": attached, "status": svc.status(), "errors": errors, "state_ko": observed}


def _hooks_run_rows(svc: Any, status: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for entry in status.get("scripts") or []:
        name = str(entry.get("name"))
        verdicts: list[str] = []
        files = 0
        try:
            snap = svc.snapshot([name])
            for (_script, item), ev in (getattr(snap, "verdicts", None) or {}).items():
                verdicts.append(f"{item}: {getattr(ev, 'status', None) or '-'} {_one_line(getattr(ev, 'summary', None), 120)}")
            files = len(getattr(snap, "files", None) or [])
        except Exception:  # noqa: BLE001 - 요약 실패는 빈 칸으로
            pass
        rows.append({"name": name, "state": entry.get("state"), "mode": entry.get("mode"), "events": int(entry.get("events") or 0),
                     "errors": int(entry.get("errors") or 0), "verdicts": verdicts, "files": files})
    return rows


def cmd_hooks_run(args: argparse.Namespace, io: IO) -> int:
    cfg = _load_cfg(args)
    _refuse_offline_write(cfg, "서버의 후킹 세션 사용 (xraygun hooks status·load·events --server {server})")
    if args.mode:
        cfg.hooks.mode = args.mode
    quiet = bool(args.json)
    svc = _require_hooks_service(cfg)
    checklist = _load_checklist(cfg.checklist)
    scripts = list(args.script or [])
    if not scripts and getattr(cfg.hooks, "builtin", "auto") == "auto":
        mod = _hooks_scripts_module()
        chosen = mod.auto_builtin_set(checklist.items, cfg.target.platform)
        if not quiet:
            io.say(f"내장 스크립트 자동 선택 {len(chosen)}개 (체크리스트 hook.* 스펙 기준)" + (f": {', '.join(chosen)}" if chosen else ""))
    bridge = _CliBridge(cfg, checklist, io, quiet=quiet)
    wait_timeout = float(getattr(cfg.hooks, "device_timeout", 10)) + float(getattr(cfg.hooks, "attach_timeout", 20)) + 5.0
    if not quiet:
        io.say(f"후킹 서비스: {getattr(svc, 'description', '-')} / 모드 {cfg.hooks.mode} / 관찰 {args.duration}초", style="bold")
    try:
        result = asyncio.run(_hooks_run_guarded(svc, bridge, duration=float(args.duration), scripts=scripts, wait_timeout=wait_timeout,
                                                io=io, quiet=quiet, load_budget=float(getattr(cfg.hooks, "load_budget", 120))))
    except KeyboardInterrupt:
        result = {"signal": int(signal.SIGINT)}
    stopping = bridge.logs[bridge.stop_from:] if quiet and bridge.stop_from is not None else []
    for level, msg, _item, _category in stopping:           # --json: 종료 중의 오류(재개하지 못한 앱 안내)는 표준 오류로 남긴다
        if level == "error":
            io.warn(msg)
    if result.get("signal"):
        interrupted = result["signal"] == int(signal.SIGINT)
        io.warn("사용자 중단" if interrupted else "종료 신호 수신 (SIGTERM) → 관찰 중단")
        return 128 + int(result["signal"])
    status = result["status"]
    rows = _hooks_run_rows(svc, status) if (result["attached"] or args.json) else []
    session = status.get("session_id")
    evidence = str(Path(_evidence_dir(cfg)) / "hooks" / session) if session else None
    if args.json:
        io.json({"attached": result["attached"], "status": status, "scripts": rows, "evidence_dir": evidence, "errors": result["errors"],
                 "events": bridge.event_lines})
        return 0 if result["attached"] and not result["errors"] else 1
    if not result["attached"]:
        # 부착되지 않았으면 0건 표는 정보가 없다: 오류 사유와 (있으면) 증적 디렉터리만 출력한다
        for err in result["errors"]:
            io.error(err)
        io.say("관찰 결과 없음 → 위 사유 조치 후 재실행")
        if evidence:
            io.say(f"증적: {evidence}", soft_wrap=True)
        return 1
    state_ko = result.get("state_ko") or status.get("state_ko") or HOOK_STATE_KO.get(str(status.get("state")), status.get("state"))
    table = _table(f"관찰 결과 ({state_ko})", "스크립트", "관찰", "판정 메시지", "파일")
    table.columns[0].no_wrap = True
    for r in rows:
        table.add_row(r["name"], f"{r['events']}건" + (f" (오류 {r['errors']})" if r["errors"] else ""), "\n".join(r["verdicts"]) or "-", str(r["files"]))
    io.table(table)
    io.raw_values()
    if evidence:
        io.say(f"증적: {evidence}", soft_wrap=True)
    for err in result["errors"]:
        io.error(err)
    return 0 if result["attached"] and not result["errors"] else 1


# --------------------------------------------------------------------------- 명령: hooks (서버)

def _hooks_status(server: str) -> dict[str, Any]:
    return _get_json(server, "/api/hooks")


def _print_hook_status(status: dict[str, Any], io: IO, *, scripts_table: bool = True) -> None:
    io.say(hook_status_line(status))
    counts = status.get("counts") or {}
    restored = status.get("restored_from")
    restored_text = f"복원 {restored} ({counts.get('restored', 0)}건)" if restored else "복원 없음"
    skew = status.get("skew_ms")
    skew_text = f"시각 차이 {skew}ms" if skew is not None else "시각 차이 미측정"
    io.say(f"세션 {status.get('session_id') or '-'} / {restored_text} / 재부착 {status.get('reconnects', 0)}회 / {skew_text}")
    if status.get("diagnostic"):
        io.say(f"진단: {status['diagnostic']}", style="bold")
    if not scripts_table:
        return
    scripts = status.get("scripts") or []
    if not scripts:
        io.say("스크립트 없음")
        return
    table = _table("스크립트", "이름", "출처", "모드", "상태", "이벤트", "오류", "항목")
    table.columns[0].no_wrap = True
    for s in scripts:
        state = str(s.get("state") or "pending")
        table.add_row(str(s.get("name")), HOOK_ORIGIN_KO.get(str(s.get("origin")), str(s.get("origin"))),
                      HOOK_MODE_KO.get(str(s.get("mode")), str(s.get("mode"))),
                      HOOK_SCRIPT_STATE_KO.get(state, state) + (" (변경됨)" if s.get("stale") else ""),
                      str(s.get("events", 0)), str(s.get("errors", 0)), ", ".join(s.get("items") or []) or "-")
    io.table(table)


def cmd_hooks_status(args: argparse.Namespace, io: IO) -> int:
    status = _hooks_status(args.server)
    if args.json:
        io.json(status)
        return 0
    _print_hook_status(status, io)
    return 0


def _hook_post(server: str, action: str, name: str | None = None, body: dict[str, Any] | None = None) -> Any:
    from .client import hook_action_path

    path = hook_action_path(action, name)
    return _request(server, "POST", path, json=body or {}).json()


def cmd_hooks_attach(args: argparse.Namespace, io: IO) -> int:
    status = _hook_post(args.server, "attach", body={"mode": args.mode})
    if args.json:
        io.json(status)
        return 0
    io.say("요청 접수: attach" + (f" ({args.mode})" if args.mode else ""))
    _print_hook_status(status, io, scripts_table=False)
    return 0


def cmd_hooks_detach(args: argparse.Namespace, io: IO) -> int:
    status = _hook_post(args.server, "detach")
    if args.json:
        io.json(status)
        return 0
    io.say("요청 접수: detach")
    _print_hook_status(status, io, scripts_table=False)
    return 0


def cmd_hooks_restart(args: argparse.Namespace, io: IO) -> int:
    before = _hooks_status(args.server)
    status = _hook_post(args.server, "restart", body={"mode": args.mode})
    if args.json:
        io.json(status)
        return 0
    old = before.get("session_id") or "-"
    io.say(f"후킹 세션 재시작: 새 세션 {status.get('session_id') or '-'} (이전 관측 버퍼 초기화, 증적은 hooks/{old}/ 에 보존)")
    _print_hook_status(status, io, scripts_table=False)
    return 0


def cmd_hooks_import(args: argparse.Namespace, io: IO) -> int:
    before = _hooks_status(args.server)
    status = _hook_post(args.server, "import", body={"session": args.session_id})
    if args.json:
        io.json(status)
        return 0
    merged = int(status.get("restored_events") or 0) - int(before.get("restored_events") or 0)
    io.say(f"후킹 관측 병합: 세션 {args.session_id}, 이벤트 {max(merged, 0)}건 → 현재 세션 {status.get('session_id') or '-'}")
    _print_hook_status(status, io, scripts_table=False)
    return 0


def _script_entry_line(entry: dict[str, Any]) -> str:
    if "state" in entry and "name" in entry:
        state = str(entry.get("state") or "")
        return (f"스크립트 {entry.get('name')}: {HOOK_SCRIPT_STATE_KO.get(state, state)} "
                f"({HOOK_MODE_KO.get(str(entry.get('mode')), str(entry.get('mode')))}, 이벤트 {entry.get('events', 0)}건)"
                + (f" / 오류: {entry['error']}" if entry.get("error") else ""))
    return hook_status_line(entry)


def _script_mode(server: str, ref: str) -> str | None:
    """서버 카탈로그(GET /api/hooks/scripts)에서 참조의 mode (이름 일치, 경로형 참조는 path 끝 구간 일치). 없으면 None."""
    entries = [e for e in (_get_json(server, "/api/hooks/scripts") or []) if isinstance(e, dict)]
    bare = ref.split(":", 1)[1] if ref.startswith("builtin:") else ref
    entry = next((e for e in entries if e.get("name") == bare), None)
    if entry is None and ("/" in ref or "\\" in ref or ref.lower().endswith(".js")):
        suffix = "/" + ref.replace("\\", "/").lstrip("./")
        entry = next((e for e in entries if str(e.get("path") or "").replace("\\", "/").endswith(suffix)), None)
    mode = entry.get("mode") if entry is not None else None
    return str(mode) if mode else None


def cmd_hooks_load(args: argparse.Namespace, io: IO) -> int:
    params = _parse_params(args.param)
    if not args.yes and _script_mode(args.server, args.name) == "probe" and not _confirm(io, PROBE_CONFIRM):
        io.say("프로브 스크립트 적용 취소 (--yes 로 확인 생략)")
        return 0
    result = _hook_post(args.server, "load", args.name, {"params": params})
    if args.json:
        io.json(result)
        return 0
    io.say(f"요청 접수: load {args.name}" + (f" (params {json.dumps(params, ensure_ascii=False)})" if params else ""))
    io.say(_script_entry_line(result))
    technique = result.get("mode") == "technique" or args.name in (result.get("bypass_active") or [])
    if technique:
        io.say(TECHNIQUE_NOTE, style="bold")
    return 0


def cmd_hooks_unload(args: argparse.Namespace, io: IO) -> int:
    result = _hook_post(args.server, "unload", args.name)
    if args.json:
        io.json(result)
        return 0
    io.say(f"요청 접수: unload {args.name}")
    io.say(_script_entry_line(result))
    return 0


def _confirm(io: IO, prompt: str) -> bool:
    """확인 질의 (질의·입력 안내는 stderr: --json 의 stdout 을 JSON 만으로 유지). 비대화형 입력이면 거절로 본다."""
    io.warn(prompt)
    io.err.print("계속 (y/N): ", end="")
    try:
        answer = input()
    except (EOFError, OSError):
        return False
    return answer.strip().lower() in ("y", "yes")


def cmd_hooks_probe(args: argparse.Namespace, io: IO) -> int:
    if not args.yes and not _confirm(io, PROBE_CONFIRM):
        io.say("탐지 시험 취소 (--yes 로 확인 생략)")
        return 0
    status = _hook_post(args.server, "probe")
    if args.json:
        io.json(status)
        return 0
    io.say("요청 접수: probe (hook_detection_probe)")
    _print_hook_status(status, io, scripts_table=False)
    return 0


def _hook_events_params(args: argparse.Namespace) -> dict[str, Any]:
    params: dict[str, Any] = {"since": int(args.since or 0), "limit": int(args.limit or 100)}
    for key in ("script", "item", "kind"):
        if getattr(args, key, None):
            params[key] = getattr(args, key)
    return params


async def _follow_events(server: str, *, want: tuple[str, ...], timeout: float | None, printer: Callable[[dict[str, Any]], None]) -> None:
    """WS 이벤트 중 want 유형만 printer 로 넘긴다 (hooks events --follow / flows watch / store --watch)."""
    from .client import WsClient

    client = WsClient(server)

    async def consume() -> None:
        async for ev in client.events():
            if ev.get("type") in want:
                printer(ev)

    try:
        if timeout:
            try:
                await asyncio.wait_for(consume(), timeout)
            except asyncio.TimeoutError:
                return
        else:
            await consume()
    finally:
        await client.close()


def _run_follow(server: str, *, want: tuple[str, ...], timeout: float | None, printer: Callable[[dict[str, Any]], None], io: IO) -> int:
    import websockets

    try:
        asyncio.run(_follow_events(server, want=want, timeout=timeout, printer=printer))
    except KeyboardInterrupt:
        io.warn("모니터링 종료 (사용자 중단)")
        return 0
    except BrokenPipeError:
        raise                                       # stdout 파이프 닫힘 (| head) → main 이 조용히 종료
    except websockets.exceptions.ConnectionClosed:
        io.warn("서버 연결 종료")
        return 0
    except (OSError, websockets.exceptions.WebSocketException) as e:
        raise CliError(f"서버 연결 실패: {server} ({e.__class__.__name__}: {e}) → 'xraygun serve' 실행 여부와 --server 값 확인") from e
    return 0


def cmd_hooks_events(args: argparse.Namespace, io: IO) -> int:
    params = _hook_events_params(args)
    if args.follow:
        wanted_script, wanted_item, wanted_kind = args.script, args.item, args.kind

        def printer(event: dict[str, Any]) -> None:
            for ev in event.get("events") or []:
                if not isinstance(ev, dict):
                    continue
                if wanted_script and ev.get("script") != wanted_script:
                    continue
                if wanted_kind and ev.get("kind") != wanted_kind:
                    continue
                if wanted_item and wanted_item != ev.get("item") and wanted_item not in (ev.get("items") or []):
                    continue
                _write(hook_event_line(ev) + "\n")

        io.raw_values()
        return _run_follow(args.server, want=("hook_events",), timeout=args.timeout, printer=printer, io=io)
    payload = _request(args.server, "GET", "/api/hooks/events", params=params).json()
    if payload.get("events"):
        io.raw_values()
    if args.json:
        io.json(payload)
        return 0
    events = payload.get("events") or []
    for ev in events:
        if isinstance(ev, dict):
            io.say(hook_event_line(ev))
    io.say(f"후킹 이벤트 {len(events)}건 (last_seq {payload.get('last_seq', 0)})" + ("" if events else " → 필터 조건 또는 부착 상태 확인"))
    return 0


def _pin_request(server: str, item: str, kind: str, ref: str, note: str | None, action: str, io: IO, *,
                 as_json: bool = False) -> dict[str, Any]:
    """POST /api/items/{item}/pins. as_json 이면 안내 줄을 출력하지 않는다 (호출부가 응답 JSON 만 stdout 에 쓴다)."""
    payload = _request(server, "POST", f"/api/items/{item}/pins", json={"action": action, "kind": kind, "ref": ref, "note": note}).json()
    if as_json:
        return payload
    pinned = (payload.get("state") or {}).get("pinned") or []
    entry = next((p for p in pinned if p.get("kind") == kind and p.get("ref") == ref), None)
    if action == "pin":
        io.say(f"증적 지정: {ref} → {item} ({(entry or {}).get('label') or '-'})")
    else:
        io.say(f"증적 지정 해제: {ref} → {item}")
    return payload


def _hook_ref(args: argparse.Namespace) -> str:
    session = getattr(args, "session", None)
    if not session:
        session = _hooks_status(args.server).get("session_id")
        if not session:
            raise CliError("현재 후킹 세션 없음 → --session ID 지정 (hk-…)")
    return f"{session}:{int(args.seq)}"


def cmd_hooks_pin(args: argparse.Namespace, io: IO) -> int:
    payload = _pin_request(args.server, args.item, "hook", _hook_ref(args), args.note, "pin", io, as_json=args.json)
    if args.json:
        io.json(payload)
    return 0


def cmd_hooks_unpin(args: argparse.Namespace, io: IO) -> int:
    payload = _pin_request(args.server, args.item, "hook", _hook_ref(args), None, "unpin", io, as_json=args.json)
    if args.json:
        io.json(payload)
    return 0


HOOKS_HANDLERS: dict[str, Callable[[argparse.Namespace, IO], int]] = {
    "init": cmd_hooks_init, "list": cmd_hooks_list, "lint": cmd_hooks_lint, "new": cmd_hooks_new, "run": cmd_hooks_run,
    "status": cmd_hooks_status, "attach": cmd_hooks_attach, "detach": cmd_hooks_detach, "restart": cmd_hooks_restart,
    "import": cmd_hooks_import, "load": cmd_hooks_load, "unload": cmd_hooks_unload, "probe": cmd_hooks_probe,
    "events": cmd_hooks_events, "pin": cmd_hooks_pin, "unpin": cmd_hooks_unpin,
}


def _dispatch_group(group: str, handlers: dict[str, Callable[[argparse.Namespace, IO], int]], args: argparse.Namespace, io: IO) -> int:
    command = getattr(args, f"{group}_cmd", None)
    if not command:
        raise CliError(f"{group} 하위 명령 필요: {', '.join(handlers)} (xraygun {group} --help)")
    return handlers[command](args, io)


def cmd_hooks(args: argparse.Namespace, io: IO) -> int:
    return _dispatch_group("hooks", HOOKS_HANDLERS, args, io)


# --------------------------------------------------------------------------- 명령: flows (트래픽)

def _report_lines(report: dict[str, Any]) -> list[str]:
    kind = str(report.get("kind") or "")
    assigned = int(report.get("assigned") or 0)
    lines = [f"{report.get('file')}: {report.get('imported', 0)}건 수락, " + (f"세션에 넣음 {assigned}건, " if assigned else "")
             + f"중복 {report.get('merged', 0)}, 거부 {report.get('invalid', 0)} ({IMPORT_KIND_KO.get(kind, kind)})"]
    notes = [str(n) for n in (report.get("notes") or [])]
    if kind == "burp_log" and not any("추정" in n for n in notes):
        notes.insert(0, "Burp 로그 형식 추정 해석 → 응답 매칭은 순서 기반, 실측 샘플로 검증 필요")
    lines += [f"  - {n}" for n in notes]
    return lines


async def _import_offline(svc: Any, files: Sequence[str], *, kind: str | None, session: str | None, responses: str | None,
                          force: bool = False) -> list[dict[str, Any]]:
    """서버 없이 가져오기: 저장소 복원 → import_file → flush. 보고서는 사전 목록. force 는 지정했을 때만 전달한다.

    저장소는 close_open=False 로 연다: 열린 캡처 세션을 server-stop 으로 닫지 않고 활성 세션 표식을 그대로 둔다 (다음 serve 시작이
    정상 절차로 닫음). imports.json 은 저장 시 디스크 기록과 합쳐지므로 다른 프로세스의 기록을 지우지 않는다 (D4)."""
    extra: dict[str, Any] = {"force": True} if force else {}
    store = getattr(svc, "store", None)
    if store is not None and callable(getattr(store, "reload", None)):
        store.reload(close_open=False)
    reports: list[dict[str, Any]] = []
    for f in files:
        report = await svc.import_file(f, kind=kind, session=session, responses=responses, **extra)
        data = report.to_dict() if callable(getattr(report, "to_dict", None)) else dict(vars(report))
        reports.append(data)
    if store is not None and callable(getattr(store, "flush", None)):
        store.flush(force=True)
    if store is not None and callable(getattr(store, "close", None)):
        store.close()
    return reports


def cmd_flows_import(args: argparse.Namespace, io: IO) -> int:
    offline = bool(getattr(args, "project", None) or getattr(args, "demo", None))
    reports: list[dict[str, Any]] = []
    if offline:
        cfg = _load_cfg(args)
        _refuse_offline_write(cfg, "--server {server} 로 가져오기 (오프라인 가져오기는 서버의 플로우 저장소를 따로 고쳐 씀)")
        svc = _require_traffic_service(cfg)
        for f in args.files:
            if not Path(f).is_file():
                raise CliError(f"가져오기 파일 없음: {f}")
        try:
            reports = asyncio.run(_import_offline(svc, args.files, kind=args.kind, session=args.session, responses=args.responses,
                                                  force=bool(getattr(args, "force", False))))
        except Exception as e:  # noqa: BLE001 - 서비스 거부 문구 그대로
            detail = getattr(e, "detail", None) or (_oserror_ko(e) if isinstance(e, OSError) else str(e))
            raise CliError(f"가져오기 실패: {detail}") from e
    else:
        for f in args.files:
            reports.append(_request(args.server, "POST", "/api/flows/import",
                                    json={"path": str(Path(f).resolve()), "kind": args.kind, "session": args.session,
                                          "responses": str(Path(args.responses).expanduser().resolve()) if args.responses else None, "force": bool(getattr(args, "force", False))}).json())
    rejected_only = [r for r in reports
                     if not any(int(r.get(k) or 0) for k in ("imported", "assigned", "merged")) and int(r.get("invalid") or 0) > 0]
    rc = 2 if rejected_only else 0
    if args.json:
        io.json(reports)
    else:
        for report in reports:
            _print_lines(io, _report_lines(report), soft_wrap=True)                # 첫 줄이 파일 경로
        total, assigned = (sum(int(r.get(k) or 0) for r in reports) for k in ("imported", "assigned"))
        io.say(f"가져오기 완료: 파일 {len(reports)}개, 플로우 {total}건" + (f", 세션에 넣음 {assigned}건" if assigned else "")
               + (" (오프라인: 서버 미감지, 프로젝트 저장소에 직접 기록)" if offline else " → xraygun flows list 로 확인"))
    if rejected_only:
        rejected = sum(int(r.get("invalid") or 0) for r in rejected_only)
        io.warn(f"수락 0건 파일 {len(rejected_only)}개 (거부 {rejected}건) → --kind 형식과 파일 내용 확인 (종료 코드 2)")
    return rc


def _flow_time_arg(key: str, value: Any) -> Any:
    """flows list --since/--until 값 검사: epoch 초 또는 ISO 8601 (서버·저장소와 같은 규칙 flows.model.parse_iso). 해석할 수 없는 값은
    요청 전에 저장소와 같은 문구로 거부한다 (U6: 종전에는 서버가 값을 무시한 채 '(필터 적용)' 으로 표시될 수 있었음)."""
    if value is None or str(value).strip() == "":
        return None
    text = str(value).strip()
    try:
        float(text)
        return text
    except ValueError:
        pass
    from .flows.model import parse_iso
    from .flows.store import QUERY_TIME_ERROR
    if parse_iso(text) is None:
        raise CliError(QUERY_TIME_ERROR.format(key=key, value=text))
    return text


def _flow_filters(args: argparse.Namespace) -> dict[str, Any]:
    params: dict[str, Any] = {}
    for key, attr in (("session", "session"), ("host", "host"), ("kind", "kind"), ("tag", "tag"), ("attr_min", "attr_min"),
                      ("since", "since"), ("until", "until"), ("q", "q"), ("limit", "limit")):
        value = getattr(args, attr, None)
        if key in ("since", "until"):
            value = _flow_time_arg(key, value)
        if value is not None and value != "":
            params[key] = value
    return params


def cmd_flows_list(args: argparse.Namespace, io: IO) -> int:
    payload = _request(args.server, "GET", "/api/flows", params=_flow_filters(args)).json()
    if payload.get("flows"):
        io.raw_values()
    if args.json:
        io.json(payload)
        return 0
    rows = payload.get("flows") or []
    table = _table(f"플로우 (총 {payload.get('total', len(rows))}건)", "ID", "시각", "종류", "메서드", "호스트", "경로", "상태", "TLS", "귀속", "플래그", "세션")
    for column in table.columns:     # 행 1개 = 줄 1개: 폭이 모자라면 경로와 플래그만 말줄임, 단어 중간 접힘 없음
        column.no_wrap = True
        column.overflow = "ellipsis"
    table.columns[5].min_width, table.columns[9].min_width = 7, 6
    for r in rows:
        kind = str(r.get("kind") or "")
        status = r.get("status")
        table.add_row(str(r.get("id") or "-"), _clock(r.get("ts")), FLOW_KIND_KO.get(kind, kind), str(r.get("method") or "-"), str(r.get("host") or "-"),
                      _one_line(r.get("path"), 60) or "-", str(status) if status is not None else ("실패" if r.get("tls_failed") else "-"),
                      str(r.get("tls_version") or "-"), FLOW_ATTR_KO.get(str(r.get("attr")), str(r.get("attr") or "-")),
                      ", ".join(str(t) for t in (r.get("tags") or [])) or "-", str(r.get("session") or "-"))
    io.table(table)
    filtered = any(key != "limit" for key in _flow_filters(args))       # limit 은 표시 건수일 뿐 필터가 아니다
    io.say(f"플로우 {len(rows)}/{payload.get('total', len(rows))}건 표시" + (" (필터 적용)" if filtered else ""))
    return 0


def cmd_flows_show(args: argparse.Namespace, io: IO) -> int:
    flow = _request(args.server, "GET", f"/api/flows/{args.flow_id}", params={"body": "full" if args.body else "preview"}).json()
    if flow.get("mask_mode", "off") == "off":
        io.raw_values()
    if args.json:
        io.json(flow)
        return 0
    request, response = flow.get("request") or {}, flow.get("response") or {}
    attribution = flow.get("attribution") or {}
    kind = str(flow.get("kind") or "")
    io.say(f"플로우 {flow.get('id')} ({FLOW_KIND_KO.get(kind, kind)}) / 시각 {_clock(flow.get('ts'))} / 세션 {flow.get('session') or '-'}", style="bold")
    if request:
        io.say(f"요청: {request.get('method')} {request.get('url')} ({request.get('http_version') or '-'})", soft_wrap=True)
    if response:
        io.say(f"응답: {response.get('status')} {response.get('reason') or ''} ({(response.get('body') or {}).get('size') or 0} bytes)")
    if flow.get("error"):
        io.say(f"오류: {(flow.get('error') or {}).get('msg')}")
    client, server = flow.get("client") or {}, flow.get("server") or {}
    io.say(f"TLS: 클라이언트 {client.get('tls_version') or '-'} {client.get('cipher') or ''} / 서버 {server.get('tls_version') or '-'} / SNI {client.get('sni') or '-'}")
    io.say(f"호스트 분류 {FLOW_HOST_CLASS_KO.get(str(flow.get('host_class')), str(flow.get('host_class')))} / "
           f"귀속 {FLOW_ATTR_KO.get(str(attribution.get('level')), str(attribution.get('level') or '-'))} ({attribution.get('score')}) / "
           f"CA 신뢰 {CA_TRUST_KO.get(str(flow.get('ca_trust')), str(flow.get('ca_trust')))}")
    io.say(f"플래그: {', '.join(flow.get('tags') or []) or '-'} / 민감 패턴: {', '.join(flow.get('sensitive_hits') or []) or '-'} / "
           f"마커: {', '.join(flow.get('markers') or []) or '-'} / 우회 중: {', '.join(flow.get('bypass_active') or []) or '없음'}")
    for jwt in flow.get("jwt") or []:
        io.say(f"JWT: {json.dumps(jwt, ensure_ascii=False)}")
    for side, message in (("요청 헤더", request), ("응답 헤더", response)):
        for name, value in message.get("headers") or []:
            io.say(f"  {side}: {name}: {value}")
    if args.body:
        for side, message in (("요청 본문", request), ("응답 본문", response)):
            body = message.get("body") or {}
            text = body.get("text") if body.get("text") is not None else body.get("preview")
            if text:
                io.say(f"{side} ({body.get('content_type') or '-'}, {body.get('size') or 0} bytes{', 잘림' if body.get('truncated') else ''}):")
                io.raw(str(text))
    return 0


# 호스트 인벤토리 열 (§6.9 대시보드 #flows-hosts·§8.6 리포트와 같은 표기)
HOST_INVENTORY_COLUMNS: tuple[str, ...] = ("호스트", "분류", "건수", "복호화", "핸드셰이크 실패", "평문", "민감", "최초", "최근")
STATS_KEYS: tuple[str, ...] = ("flows", "in_memory", "sessions", "hosts", "tls_failed", "cleartext", "tls_legacy", "sensitive", "pii_flows",
                               "token_in_url", "unsessioned", "deduped", "evicted", "invalid", "imports", "last_ts", "watch_dir", "warning")
# flows stats 표기 (리포트 §8.6 와 같은 용어): 키 → 라벨, 사전형 값의 하위 키 → 라벨
STATS_LABEL_KO: dict[str, str] = {
    "flows": "플로우", "in_memory": "메모리 보관", "sessions": "세션", "hosts": "호스트", "tls_failed": "TLS 실패", "cleartext": "평문",
    "tls_legacy": "레거시 TLS", "sensitive": "민감 패턴", "pii_flows": "개인정보 플로우", "token_in_url": "URL 토큰",
    "unsessioned": "세션 미배정", "deduped": "중복 병합", "evicted": "보관 상한 초과 (jsonl 기록 유지)", "invalid": "무효",
    "imports": "가져오기 파일", "last_ts": "마지막 수신", "watch_dir": "감시 디렉터리", "warning": "경고",
    "by_kind": "종류", "by_class": "호스트 분류", "by_attribution": "귀속", "sources": "출처",
    "handshake_failed_hosts": "핸드셰이크 실패 호스트", "decrypted_first_party_hosts": "복호화 1차 호스트",
}
STATS_SOURCE_KO: dict[str, str] = {**IMPORT_KIND_KO, "mitmproxy": "mitmproxy 애드온", "burp": "Burp", "caido": "Caido", "unknown": "미상"}
STATS_SUBKEY_KO: dict[str, dict[str, str]] = {"by_kind": FLOW_KIND_KO, "by_class": FLOW_HOST_CLASS_KO, "by_attribution": FLOW_ATTR_KO,
                                              "sources": STATS_SOURCE_KO}


def cmd_flows_stats(args: argparse.Namespace, io: IO) -> int:
    stats = _request(args.server, "GET", "/api/flows/stats", params={"session": args.session} if args.session else None).json()
    if args.json:
        io.json(stats)
        return 0
    active = stats.get("active_session") or {}
    io.say(f"트래픽 통계" + (f" (세션 {args.session})" if args.session else ""), style="bold")
    for key in STATS_KEYS:
        if key in stats:
            value = stats[key]
            if key == "last_ts" and value:
                value = f"{_clock(value)} ({value})"
            io.say(f"  {STATS_LABEL_KO.get(key, key)}: {value if value not in (None, '') else '-'}")
    for key in ("by_kind", "by_class", "by_attribution", "sources"):
        if stats.get(key):
            labels = STATS_SUBKEY_KO.get(key, {})
            io.say(f"  {STATS_LABEL_KO[key]}: " + ", ".join(f"{labels.get(str(k), str(k))} {v}" for k, v in stats[key].items()))
    for key in ("handshake_failed_hosts", "decrypted_first_party_hosts"):
        if stats.get(key):
            io.say(f"  {STATS_LABEL_KO[key]}: {', '.join(stats[key])}")
    if isinstance(active, dict) and active:
        io.say(f"  활성 세션: {active.get('id')} ({active.get('name') or '-'}, CA 신뢰 {CA_TRUST_KO.get(str(active.get('ca_trust')), '-')})")
    else:
        io.say("  활성 세션: 없음")
    return 0


def cmd_flows_hosts(args: argparse.Namespace, io: IO) -> int:
    rows = _request(args.server, "GET", "/api/flows/hosts", params={"session": args.session} if args.session else None).json()
    if args.json:
        io.json(rows)
        return 0
    table = _table(f"호스트 인벤토리 ({len(rows)}개)", *HOST_INVENTORY_COLUMNS)
    table.columns[0].no_wrap = True
    for r in rows:
        table.add_row(str(r.get("host")), FLOW_HOST_CLASS_KO.get(str(r.get("class")), str(r.get("class"))), str(r.get("count", 0)),
                      str(r.get("decrypted", 0)), str(r.get("tls_failed", 0)), str(r.get("cleartext", 0)), str(r.get("sensitive", 0)),
                      _clock(r.get("first_ts")), _clock(r.get("last_ts")))
    io.table(table)
    return 0


def cmd_flows_watch(args: argparse.Namespace, io: IO) -> int:
    wanted = args.session

    def printer(event: dict[str, Any]) -> None:
        for row in event.get("added") or []:
            if isinstance(row, dict) and (not wanted or row.get("session") == wanted):
                _write(flow_row_line(row) + "\n")
        warning = (event.get("stats") or {}).get("warning")
        if warning:
            _write(escape_controls(f"[{_clock(event.get('ts'))}] 주의: {warning}") + "\n")

    io.raw_values()
    return _run_follow(args.server, want=("flows",), timeout=args.timeout, printer=printer, io=io)


def _session_line(sess: dict[str, Any], platform: str | None = None) -> str:
    """세션 한 줄: 전송 라벨은 세션 자체의 platform(서버가 돌려줌)을 우선하고 없을 때만 로컬 프로젝트의 플랫폼을 쓴다 (--server 만으로
    iOS 서버를 볼 때 Android 문구가 나오지 않도록); 마커(flows mark consent|phase)가 있으면 `마커 consent 20:19:54, phase 로그인 …` 를 덧붙인다."""
    proxy = sess.get("proxy") or {}
    tweaks = sess.get("tweaks") or []
    markers = session_markers_text(sess.get("markers"), sep=", ")
    return (f"{sess.get('id')} (앱 {sess.get('app') or '-'}, 기기 {sess.get('device') or '-'}, "
            f"CA 신뢰 {CA_TRUST_KO.get(str(sess.get('ca_trust')), str(sess.get('ca_trust')))}, "
            f"전송 {transport_label(proxy.get('transport'), sess.get('platform') or platform)}, 변경 {', '.join(tweaks) if tweaks else '없음'}"
            + (f", 마커 {markers}" if markers else "") + ")")


def _project_platform(args: argparse.Namespace) -> str | None:
    """-p/--demo 또는 현재 디렉터리의 xraygun.yaml 이 있으면 그 플랫폼 (전송 라벨 표기용), 없거나 읽을 수 없으면 None."""
    try:
        cfg = _optional_cfg(args)
    except CliError:
        return None
    return cfg.target.platform if cfg is not None else None


def _resolve_auto_trust(args: argparse.Namespace, io: IO) -> dict[str, Any]:
    """--ca-trust auto: Android 프로젝트의 CA 파일을 기기 저장소에서 확인해 ca_trust·해시·지문을 돌려준다."""
    cfg = _optional_cfg(args)
    if cfg is None:
        raise CliError(CA_FILE_UNSET)
    if cfg.target.platform == "ios":
        raise CliError(IOS_CA_AUTO_UNSUPPORTED)
    dp = _deviceproxy_module()
    path = _resolve_ca_file(cfg)
    if path is None:
        raise CliError(CA_FILE_UNSET)
    try:
        identity = dp.ca_identity(path)
    except ValueError as e:
        raise CliError(str(e)) from e
    adb = _adb_backend(cfg)
    check = dp.android_ca_check(adb, identity, state=dp.load_device_state(_evidence_dir(cfg)))
    for line in _name_session_server(cfg, check.get("lines") or [], server=args.server):
        if getattr(args, "json", False):
            io.note(line)                               # --json: stdout 은 세션 JSON 만, 기기 확인 내용은 stderr
        else:
            io.say(line, soft_wrap=True)
    return {"ca_trust": check.get("ca_trust") or "unknown", "ca_hash": identity.hash, "ca_fingerprint": identity.sha256}


def _session_fields(args: argparse.Namespace, io: IO) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    if getattr(args, "name", None):
        fields["name"] = args.name
    if getattr(args, "note", None):
        fields["notes"] = args.note
    if getattr(args, "transport", None):
        fields["transport"] = args.transport
    if getattr(args, "tls_floor_lowered", False):
        fields["tls_floor_lowered"] = True
    if getattr(args, "tweak", None):
        fields["tweaks"] = list(args.tweak)
    trust = getattr(args, "ca_trust", None)
    if trust == "auto":
        fields.update(_resolve_auto_trust(args, io))
    elif trust:
        fields["ca_trust"] = trust
    return fields


def cmd_flows_session(args: argparse.Namespace, io: IO) -> int:
    action = args.action
    server = args.server
    platform = _project_platform(args)
    retag = bool(getattr(args, "retag", False))
    if retag and action != "update":
        raise CliError("--retag 은 update 전용 → xraygun flows session update --ca-trust VALUE --retag")
    if action == "status":
        payload = _request(server, "GET", "/api/flows/sessions").json()
        if args.json:
            io.json(payload)
            return 0
        active = payload.get("active")
        io.say("활성 캡처 세션: " + (_session_line(active, platform) if active else "없음 → xraygun flows session start"), style="bold")
        sessions = payload.get("sessions") or []
        table = _table(f"캡처 세션 {len(sessions)}개", "ID", "이름", "시작", "종료", "CA 신뢰", "플로우", "TLS 실패", "변경", "마커", "자동")
        table.columns[0].no_wrap = True
        for s in sessions:
            table.add_row(str(s.get("id")), str(s.get("name") or "-"), _short_ts(s.get("started")), _short_ts(s.get("ended")) if s.get("ended") else "진행 중",
                          CA_TRUST_KO.get(str(s.get("ca_trust")), str(s.get("ca_trust"))), str(s.get("flows", 0)), str(s.get("tls_failures", 0)),
                          ", ".join(s.get("tweaks") or []) or "-", session_markers_text(s.get("markers"), sep=", ") or "-",
                          "예" if s.get("auto") else "아니오")
        io.table(table)
        return 0
    if action == "start":
        fields = _session_fields(args, io)            # --ca-trust auto 의 실패는 서버 요청 전에 드러난다
        before = _request(server, "GET", "/api/flows/sessions").json().get("active") or {}
        sess = _request(server, "POST", "/api/flows/session", json={"action": "start", **fields}).json()
        if args.json:
            io.json(sess)
            return 0
        if before and before.get("auto"):
            io.say(f"자동 시작 세션 {before.get('id')} 종료 후 교체")
        io.say(f"캡처 세션 시작: {_session_line(sess, platform)}", style="bold")
        _print_lines(io, SESSION_LADDER)
        if sess.get("platform") == "ios":
            io.say(IOS_TRUST_REMINDER, style="bold")
        return 0
    if action == "stop":
        sess = _request(server, "POST", "/api/flows/session", json={"action": "stop", "id": args.session_id}).json()
        if args.json:
            io.json(sess)
            return 0
        io.say(f"캡처 세션 종료: {sess.get('id')} (플로우 {sess.get('flows', 0)}건, TLS 실패 {sess.get('tls_failures', 0)}건) → flow.* 최종 평가 (flow-end)")
        return 0
    if action == "update":
        fields = _session_fields(args, io)
        if retag:
            if not fields.get("ca_trust"):
                raise CliError("--retag 은 --ca-trust 와 함께 지정 (재지정할 CA 신뢰 값 필요) → xraygun flows session update --ca-trust VALUE --retag")
            fields["retag"] = True
        if not fields:
            raise CliError("갱신할 값 없음 → --ca-trust, --transport, --tls-floor-lowered, --tweak, --name, --note 중 지정")
        sess = _request(server, "POST", "/api/flows/session", json={"action": "update", "id": args.session_id, **fields}).json()
        if args.json:
            io.json(sess)
            return 0
        io.say(f"캡처 세션 갱신: {sess.get('id')} ({', '.join(sorted(fields))})")
        io.say(f"  {_session_line(sess, platform)}")
        return 0
    if action == "resume":
        if not args.session_id:
            raise CliError(_resume_hint(_request(server, "GET", "/api/flows/sessions").json().get("sessions") or []))
        sess = _request(server, "POST", "/api/flows/session", json={"action": "resume", "id": args.session_id}).json()
        if args.json:
            io.json(sess)
            return 0
        io.say(f"캡처 세션 재개: {sess.get('id')}")
        io.say(f"  {_session_line(sess, platform)}")
        return 0
    raise CliError(f"알 수 없는 action: {action}")


def _resume_hint(sessions: Sequence[Any]) -> str:
    """resume 에 ID 가 없을 때의 안내: 서버의 세션 목록에서 최근 종료 세션 id (최대 3개, 종료 시각 역순)를 FlowService.resume_hint 와 같은
    문구로 적는다 (E2E-08: 종전 'cap-…' 자리표시자)."""
    from .flows.model import parse_iso
    from .flows.service import RESUME_ID_HINT, RESUME_NO_SESSION_HINT

    ended = [s for s in sessions if isinstance(s, dict) and s.get("id") and s.get("ended")]
    if not ended:
        return RESUME_NO_SESSION_HINT
    ended.sort(key=lambda s: (parse_iso(str(s.get("ended"))) or 0.0, str(s.get("id"))), reverse=True)
    ids = [str(s["id"]) for s in ended[:3]]
    return RESUME_ID_HINT.format(id=ids[0], ids=", ".join(ids))


def cmd_flows_mark(args: argparse.Namespace, io: IO) -> int:
    label = str(args.label or "").strip() or None
    if args.kind == "phase" and not label:
        raise CliError("phase 마커는 --label 필요 (예: --label 로그인) → 라벨 없는 단계 마커는 구간 구분에 쓸 수 없음")
    marker = {"kind": args.kind, "label": label, "ts": args.at}
    sess = _request(args.server, "POST", "/api/flows/session", json={"action": "mark", "marker": marker}).json()
    if args.json:
        io.json(sess)
        return 0
    last = (sess.get("markers") or [{}])[-1]
    io.say(f"세션 마커 기록: {args.kind} {args.label or '-'} ({last.get('ts') or args.at or '-'}) → 세션 {sess.get('id')}")
    return 0


def cmd_flows_pin(args: argparse.Namespace, io: IO) -> int:
    payload = _pin_request(args.server, args.item, "flow", args.flow_id, args.note, "pin", io, as_json=args.json)
    if args.json:
        io.json(payload)
    return 0


def cmd_flows_unpin(args: argparse.Namespace, io: IO) -> int:
    payload = _pin_request(args.server, args.item, "flow", args.flow_id, None, "unpin", io, as_json=args.json)
    if args.json:
        io.json(payload)
    return 0


FLOWS_HANDLERS: dict[str, Callable[[argparse.Namespace, IO], int]] = {
    "import": cmd_flows_import, "list": cmd_flows_list, "show": cmd_flows_show, "stats": cmd_flows_stats, "hosts": cmd_flows_hosts,
    "watch": cmd_flows_watch, "session": cmd_flows_session, "mark": cmd_flows_mark, "pin": cmd_flows_pin, "unpin": cmd_flows_unpin,
}


def cmd_flows(args: argparse.Namespace, io: IO) -> int:
    return _dispatch_group("flows", FLOWS_HANDLERS, args, io)


# --------------------------------------------------------------------------- 명령: proxy (기기 프록시)

def _ios_guide_lines(cfg: ProjectConfig | None, tool: str | None) -> list[str]:
    dp = _deviceproxy_module()
    tool_name = tool or (cfg.traffic.proxy_tool if cfg is not None else "mitmproxy")
    listen = cfg.traffic.proxy_listen if cfg is not None else None
    lines = dp.ios_guidance(tool_name, listen=listen)
    return lines if cfg is None else _name_session_server(cfg, lines)


def cmd_proxy_status(args: argparse.Namespace, io: IO) -> int:
    cfg = _load_cfg(args)
    if cfg.target.platform != "android":
        lines = _ios_guide_lines(cfg, None)
        if args.json:
            io.json({"platform": cfg.target.platform, "manual": True, "lines": lines})
            return 0
        _print_lines(io, lines, soft_wrap=True)
        return 0
    dp = _deviceproxy_module()
    adb = _adb_backend(cfg)
    status = dp.android_proxy_status(adb)
    probe = None
    if status.get("host") and status.get("port"):
        try:
            probe = dp.android_proxy_probe(adb, status["host"], status["port"])
        except ValueError as e:
            probe = {"ok": False, "line": f"프로브 생략: {e}"}
    if args.json:
        io.json({"platform": "android", "status": status, "probe": probe})
        return 0
    io.say(f"기기 프록시 상태 ({adb.description})", style="bold")
    _print_lines(io, status.get("lines") or [])
    for err in status.get("errors") or []:
        io.warn(err)
    if probe is not None:
        io.say(probe.get("line") or "-", style=None if probe.get("ok") else "bold")
    return 0


def cmd_proxy_set(args: argparse.Namespace, io: IO) -> int:
    cfg, adb = _android_only(args)
    dp = _deviceproxy_module()
    usb = args.usb is not None
    if usb:
        port = int(args.usb) if args.usb else cfg.traffic.listen_port
        host = "127.0.0.1"
    elif args.target:
        try:
            host, port = dp.parse_proxy_target(args.target)
        except ValueError as e:
            raise CliError(str(e)) from e
    else:
        raise CliError("프록시 대상 필요: HOST:PORT 또는 --usb [PORT]")
    try:
        result = dp.android_proxy_set(adb, host, port, usb=usb, evidence_dir=_evidence_dir(cfg))
    except ValueError as e:
        raise CliError(str(e)) from e
    except KeyboardInterrupt:
        io.warn("사용자 중단 → 프록시 설정 원복 (이전 값 복구, 등록한 adb reverse 제거)")
        return 130
    if args.json:
        io.json(result)
        return 0
    _print_lines(io, result.get("lines") or [])
    if not result.get("ok"):
        io.warn("프록시 설정 재확인 실패 → xraygun proxy status 로 확인")
        return 1
    return 0


def cmd_proxy_clear(args: argparse.Namespace, io: IO) -> int:
    cfg, adb = _android_only(args)
    dp = _deviceproxy_module()
    result = dp.android_proxy_clear(adb, evidence_dir=_evidence_dir(cfg))
    if args.json:
        io.json(result)
        return 0
    _print_lines(io, result.get("lines") or [])
    return 0 if result.get("ok") else 1


def cmd_proxy_probe(args: argparse.Namespace, io: IO) -> int:
    cfg, adb = _android_only(args)
    dp = _deviceproxy_module()
    host = args.host or ("127.0.0.1" if cfg.traffic.transport == "usb" else cfg.traffic.listen_host)
    port = int(args.port) if args.port else cfg.traffic.listen_port
    try:
        result = dp.android_proxy_probe(adb, host, port)
    except ValueError as e:
        raise CliError(str(e)) from e
    if args.json:
        io.json(result)
        return 0
    io.say(result.get("line") or "-", style=None if result.get("ok") else "bold")
    return 0 if result.get("ok") else 1


def cmd_proxy_restore(args: argparse.Namespace, io: IO) -> int:
    cfg, adb = _android_only(args)
    dp = _deviceproxy_module()
    evidence = _evidence_dir(cfg)
    result = dp.android_proxy_restore(adb, dp.load_device_state(evidence), evidence_dir=evidence)
    if args.json:
        io.json(result)
        return 0
    _print_lines(io, result.get("lines") or [])
    return 0 if result.get("ok") else 1


def addon_path() -> Path:
    """xraygun/proxy_addon.py 절대 경로 (mitmdump -s 인자)."""
    from importlib import resources

    return Path(str(resources.files("xraygun") / "proxy_addon.py"))


INGEST_TOKEN_NOTES: tuple[str, ...] = (
    "수집 토큰은 명령줄 대신 mitmdump 를 실행할 셸의 환경 변수 XRAYGUN_INGEST_TOKEN 으로 전달 (명령줄 값은 프로세스 목록에 노출)",
    "  Linux/macOS: export XRAYGUN_INGEST_TOKEN='<traffic.ingest_token>' / Windows cmd: set XRAYGUN_INGEST_TOKEN=<traffic.ingest_token> / "
    "PowerShell: $env:XRAYGUN_INGEST_TOKEN='<traffic.ingest_token>'",
)


def shell_join(parts: Sequence[str]) -> str:
    """인자 목록 → 셸에 붙여 넣을 한 줄. POSIX 는 shlex 인용(공백·특수 문자가 있는 경로만 따옴표), win32 는 cmd.exe·PowerShell 이
    받아들이는 큰따옴표 인용(subprocess.list2cmdline)."""
    if sys.platform == "win32":
        return subprocess.list2cmdline(list(parts))
    return shlex.join(list(parts))


def addon_argv(cfg: ProjectConfig | None, *, phase: str = "capture", listen_host: str | None = None, addon: Path | None = None) -> list[str]:
    """프로젝트 설정이 반영된 mitmdump 인자 목록 (addon_command 의 원본, --json 의 argv)."""
    path = addon or addon_path()
    traffic = cfg.traffic if cfg is not None else None
    host = listen_host or (traffic.listen_host if traffic is not None else "127.0.0.1")
    port = traffic.listen_port if traffic is not None else 8080
    url = (cfg.server_url if cfg is not None else DEFAULT_SERVER) + "/api/flows"
    parts = ["mitmdump", "--listen-host", host, "--listen-port", str(port), "-s", str(path), "--set", f"xraygun_url={url}",
             "--set", "xraygun_session=auto"]
    if traffic is not None and traffic.transport == "wireguard":
        parts += ["--mode", "wireguard"]
    if traffic is not None and traffic.mask_mode and traffic.mask_mode != "off":
        parts += ["--set", f"xraygun_mask_mode={traffic.mask_mode}"]
    # 수집 토큰은 명령줄에 싣지 않는다: --set xraygun_token=$VAR 도 셸이 값을 펼쳐 프로세스 목록(ps, /proc/<pid>/cmdline)에 남는다.
    # 애드온은 xraygun_token 이 비면 환경 변수 XRAYGUN_INGEST_TOKEN 을 읽는다 (INGEST_TOKEN_NOTES 안내).
    if phase == "tls-floor":
        parts += ["--set", "tls_version_client_min=TLS1"]
    return parts


def addon_command(cfg: ProjectConfig | None, *, phase: str = "capture", listen_host: str | None = None, addon: Path | None = None) -> str:
    """프로젝트 설정이 반영된 mitmdump 명령줄 (공백이 든 설치 경로도 그대로 복사해 실행 가능). tls-floor 단계는
    tls_version_client_min=TLS1 을 덧붙이고, wireguard 전송은 --mode wireguard."""
    return shell_join(addon_argv(cfg, phase=phase, listen_host=listen_host, addon=addon))


def cmd_proxy_addon_path(args: argparse.Namespace, io: IO) -> int:
    cfg = _optional_cfg(args)
    path = addon_path()
    if not path.is_file():
        raise CliError(f"애드온 파일 없음: {path} → 설치 상태 확인 (x-raygun 폴더에서 pip install --force-reinstall --no-deps -e .)")
    listen_host = args.listen_host
    if listen_host is None and cfg is not None and cfg.traffic.transport in ("wifi", "wireguard") and cfg.traffic.listen_is_loopback:
        dp = None
        try:
            dp = _deviceproxy_module()
        except CliError:
            dp = None
        addresses = dp.host_lan_addresses() if dp is not None else []
        listen_host = addresses[0] if addresses else "0.0.0.0"
    argv = addon_argv(cfg, phase=args.phase, listen_host=listen_host, addon=path)
    command = shell_join(argv)
    notes: list[str] = []
    if cfg is not None and cfg.traffic.ingest_token:
        notes.extend(INGEST_TOKEN_NOTES)
    if args.phase == "tls-floor":
        notes.append("TLS 하향 단계: 앱이 프록시 CA 를 신뢰하는 상태에서 캡처 세션에 --tls-floor-lowered 지정 "
                     "(xraygun flows session start --ca-trust auto --tls-floor-lowered, iOS 는 --ca-trust system) → NETWORK-03 flow.tls 평가")
    if listen_host and cfg is not None and cfg.traffic.listen_is_loopback and listen_host != cfg.traffic.listen_host:
        notes.append(f"Wi-Fi/WireGuard 전송: 리스너를 {listen_host} 에 바인드 (traffic.proxy_listen 도 같은 주소로 지정 권고)")
    if args.json:
        io.json({"addon_path": str(path), "command": command, "argv": argv, "phase": args.phase, "listen_host": listen_host, "notes": notes})
        return 0
    io.say(f"애드온 경로: {path}", soft_wrap=True)
    io.say(f"mitmdump 명령: {command}", soft_wrap=True)
    _print_lines(io, notes)
    return 0


def cmd_proxy_guide(args: argparse.Namespace, io: IO) -> int:
    cfg = _optional_cfg(args)
    dp = _deviceproxy_module()
    tool = args.tool or (cfg.traffic.proxy_tool if cfg is not None else "mitmproxy")
    ios = bool(args.ios) or (cfg is not None and cfg.target.platform == "ios")
    lines: list[str] = []
    addresses = dp.host_lan_addresses()
    if ios:
        lines += _ios_guide_lines(cfg, tool)
    else:
        listen = cfg.traffic.proxy_listen if cfg is not None else "127.0.0.1:8080"
        port = cfg.traffic.listen_port if cfg is not None else 8080
        lines += [
            f"Android 전송: USB → xraygun proxy set --usb {port} (adb reverse tcp:{port} + 기기 프록시 127.0.0.1:{port}, 리스너 {listen})",
            f"Android 전송: Wi-Fi → xraygun proxy set <호스트 LAN 주소>:{port} (리스너를 LAN 주소에 바인드, 클라이언트 격리 확인)",
            "Android 전송: 비프록시 인식 트래픽 → mitmproxy WireGuard 모드(traffic.transport: wireguard) 또는 Burp/Caido invisible proxying",
            f"프록시 CA 확인: xraygun ca check [--file CA] → ca push (사용자 저장소 설치 파일) → ca install --dry-run → --confirm (tmpfs, 재부팅 시 소멸)",
            "도달성: xraygun proxy probe (기기 셸 nc -w 3 HTTP/1.0 프로브)",
            "신뢰 사다리: 1) CA 미설치 캡처 → NETWORK-04, 2) 사용자 저장소 → NETWORK-05, 3) 시스템 저장소 → NETWORK-06, 4) 우회 스크립트 적용 → 판정 보류",
            "캡처 세션: xraygun flows session start --ca-trust auto|system|user|none (단계마다 세션 1개) → 종료 시 flow.* 최종 평가",
            f"CA 내려받기 주소: {dp.CA_DOWNLOAD_URL.get(tool, dp.CA_DOWNLOAD_URL['mitmproxy']).format(listen=listen)} (기기 브라우저, 프록시 경유)",
        ]
    lines.append(f"호스트 LAN 주소: {', '.join(addresses) if addresses else '없음'} (Wi-Fi 전송 시 proxy_listen·기기 프록시 호스트로 사용)")
    if args.json:
        io.json({"ios": ios, "tool": tool, "lines": lines, "lan_addresses": addresses})
        return 0
    _print_lines(io, lines, soft_wrap=True)
    return 0


PROXY_HANDLERS: dict[str, Callable[[argparse.Namespace, IO], int]] = {
    "status": cmd_proxy_status, "set": cmd_proxy_set, "clear": cmd_proxy_clear, "probe": cmd_proxy_probe, "restore": cmd_proxy_restore,
    "addon-path": cmd_proxy_addon_path, "guide": cmd_proxy_guide,
}


def cmd_proxy(args: argparse.Namespace, io: IO) -> int:
    return _dispatch_group("proxy", PROXY_HANDLERS, args, io)


# --------------------------------------------------------------------------- 명령: ca (프록시 CA)

def cmd_ca_hash(args: argparse.Namespace, io: IO) -> int:
    dp = _deviceproxy_module()
    try:
        identity = dp.ca_identity(str(Path(args.file).expanduser()))
    except ValueError as e:
        raise CliError(str(e)) from e
    if args.json:
        io.json(identity.to_dict())
        return 0
    _print_lines(io, identity.lines())
    return 0


def _deviceproxy_ios_module() -> Any:
    try:
        from . import deviceproxy_ios as module
    except ImportError as e:
        raise CliError(f"{DEVICEPROXY_IOS_MISSING} ({e})") from e
    return module


def _stdin_interactive() -> bool:
    """표준 입력이 터미널인지 (확인 질의를 띄울 수 있는지). 닫혔거나 판별할 수 없으면 False."""
    try:
        return bool(sys.stdin is not None and sys.stdin.isatty())
    except (AttributeError, ValueError, OSError):
        return False


def _ca_check_ios_ssh(args: argparse.Namespace, cfg: ProjectConfig, io: IO) -> int:
    """iOS(탈옥): SSH 로 기기 TrustStore.sqlite3 사본을 받아 프록시 CA 의 등록·전체 신뢰를 판정하고, 운영자가 확인하면(또는 --yes) 활성
    캡처 세션의 ca_trust 를 기록한다 (ca install 과 같은 세션 갱신 경로)."""
    if cfg.demo:
        raise CliError(SSH_DEMO_UNSUPPORTED)
    dpi = _deviceproxy_ios_module()
    identity, _path = _ca_identity_for(cfg, args.file)
    try:
        target = dpi.parse_ssh_target(args.ssh, user=args.ssh_user, key=args.ssh_key)
        result = dpi.ios_ca_check(identity, target)
    except (dpi.SshError, dpi.TrustStoreError, ValueError) as e:
        raise CliError(str(e)) from e
    return _report_ios_trust(args, cfg, io, result, identity)


def _ca_check_ios_db(args: argparse.Namespace, cfg: ProjectConfig, io: IO) -> int:
    """iOS: 백업·파일 시스템 덤프에서 꺼낸 TrustStore.sqlite3 로컬 사본(--db)으로 같은 판정 (SSH·기기 연결 불필요, 원본은 읽기만)."""
    dpi = _deviceproxy_ios_module()
    identity, _path = _ca_identity_for(cfg, args.file)
    try:
        result = dpi.ios_ca_check_file(identity, args.db)
    except (dpi.TrustStoreError, ValueError) as e:
        raise CliError(str(e)) from e
    return _report_ios_trust(args, cfg, io, result, identity)


def _report_ios_trust(args: argparse.Namespace, cfg: ProjectConfig, io: IO, result: dict[str, Any], identity: Any) -> int:
    """iOS 신뢰 저장소 판정 출력과 세션 기록 (--ssh·--db 공용).

    판정이 확정(ca_trust system|none)이면: --yes 는 질의 없이 기록, 대화형 입력은 확인 질의 뒤 기록, 비대화형 입력(스크립트·파이프)은 질의에서
    멈추지 않고 기록 명령만 안내. --json 은 판정 문서만 출력하고, --yes 면 기록 결과를 recorded {ok, session, ca_trust, server, error} 로 싣는다."""
    trust = str(result.get("ca_trust") or "unknown")
    decided = trust in ("system", "none")
    extra = {"ca_hash": identity.hash, "ca_fingerprint": identity.sha256}
    *lines, record_command = _name_session_server(cfg, [*(result.get("lines") or []), result.get("record_command") or ""])
    result = dict(result, lines=lines, record_command=record_command)
    if args.json:
        if getattr(args, "yes", False) and decided:
            result = dict(result, recorded=_record_session_trust(cfg, trust, extra))
        io.json(result)
        return 0
    _print_lines(io, result.get("lines") or [], soft_wrap=True)
    if not decided:
        return 0                 # 판정 미확정: 판정 줄이 수동 확인·기록 명령을 안내
    if getattr(args, "yes", False):
        _update_active_session_trust(cfg, io, trust, extra)
        return 0
    if not _stdin_interactive():  # 스크립트·파이프 실행: 질의에서 멈추지 않고 기록 명령만 안내
        io.say(IOS_RECORD_SKIPPED_NONINTERACTIVE.format(command=_session_update_hint(running_project_server(cfg), trust)), soft_wrap=True)
        return 0
    server = running_project_server(cfg)
    if not _confirm(io, IOS_RECORD_CONFIRM.format(trust=trust, server=server or cfg.server_url)):
        io.say(f"세션 기록 생략 → {_session_update_hint(server, trust)}", soft_wrap=True)
        return 0
    _update_active_session_trust(cfg, io, trust, extra)
    return 0


def cmd_ca_check(args: argparse.Namespace, io: IO) -> int:
    ssh_spec = getattr(args, "ssh", None)
    db_path = getattr(args, "db", None)
    if not ssh_spec and (getattr(args, "ssh_key", None) or getattr(args, "ssh_user", None)):
        raise CliError(SSH_OPTION_ORPHAN)
    if ssh_spec and db_path:
        raise CliError(SSH_DB_CONFLICT)
    if getattr(args, "yes", False) and not (ssh_spec or db_path):
        raise CliError(YES_ORPHAN)
    cfg = _load_cfg(args)
    if cfg.target.platform != "android":
        if ssh_spec:
            return _ca_check_ios_ssh(args, cfg, io)
        if db_path:
            return _ca_check_ios_db(args, cfg, io)
        lines = _ios_guide_lines(cfg, None)
        lines.insert(max(len(lines) - 1, 0), IOS_SSH_HINT)          # 마지막 줄(신뢰 상태 기록 명령) 앞
        if args.json:
            io.json({"platform": cfg.target.platform, "manual": True, "lines": lines})
            return 0
        _print_lines(io, lines, soft_wrap=True)
        return 0
    if ssh_spec:
        raise CliError(SSH_ANDROID_UNSUPPORTED)
    if db_path:
        raise CliError(DB_ANDROID_UNSUPPORTED)
    dp = _deviceproxy_module()
    identity, _path = _ca_identity_for(cfg, args.file)
    adb = _adb_backend(cfg)
    check = dp.android_ca_check(adb, identity, state=dp.load_device_state(_evidence_dir(cfg)))
    check = dict(check, lines=_name_session_server(cfg, check.get("lines") or []))
    if args.json:
        io.json(check)
        return 0
    _print_lines(io, check["lines"], soft_wrap=True)
    return 0


def cmd_ca_push(args: argparse.Namespace, io: IO) -> int:
    cfg, adb = _android_only(args)
    dp = _deviceproxy_module()
    identity, path = _ca_identity_for(cfg, args.file)
    result = dp.android_ca_push(adb, identity, path, tool=cfg.traffic.proxy_tool)
    if args.json:
        io.json(result)
        return 0
    _print_lines(io, result.get("lines") or [])
    return 0


def _session_update_hint(server: str | None, trust: str) -> str:
    """세션의 신뢰 단계를 직접 기록하는 명령. --server 가 없으면 기본 주소에 기록하는데 그곳에는 다른 프로젝트의 서버가 떠 있을 수 있으므로
    이 프로젝트의 서버 주소를 함께 적고, 실행 중이 아니면(None) 서버부터 시작하도록 안내한다."""
    prefix = "이 프로젝트의 서버 시작 후 " if server is None else ""
    return f"{prefix}xraygun flows session update --server {shell_join([server or 'URL'])} --ca-trust {trust}"


def _name_session_server(cfg: ProjectConfig, lines: Iterable[str], *, server: str | None = None) -> list[str]:
    """판정·안내 줄의 세션 기록 명령에 서버 주소를 적는다: server, 없으면 이 프로젝트의 서버(실행 중인 주소, 그다음 설정의 주소). 기본 주소만 쓰면 그대로 둔다.
    주소 확인은 명령이 든 줄이 있을 때 1회만 한다 (서버가 꺼져 있으면 Windows 에서 확인마다 약 1.7초)."""
    lines = [str(line) for line in lines]
    command = "xraygun flows session update"
    addresses = {server} if server else {_server_marker_url(cfg) or DEFAULT_SERVER, cfg.server_url}
    if addresses == {DEFAULT_SERVER} or not any(f"{command} --ca-trust" in line for line in lines):
        return lines
    target = shell_join([server or running_project_server(cfg) or cfg.server_url])
    return [line.replace(f"{command} --ca-trust", f"{command} --server {target} --ca-trust") for line in lines]


def _record_session_trust(cfg: ProjectConfig, trust: str, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    """실행 중인 서버(running_project_server, IPv6 대괄호 표기)의 활성 캡처 세션 ca_trust 갱신 → {ok, session, ca_trust, server, error}.
    extra 는 함께 기록할 세션 필드(ca_hash·ca_fingerprint). 서버가 없거나 거부하면 ok False 와 error 문구.
    같은 증적 디렉터리를 쓰는 서버에만 기록한다: 기본 주소에 다른 프로젝트의 서버가 떠 있으면 시뮬레이션(--demo)이나 다른 앱의 판정이
    그 세션의 신뢰 단계를 바꿔 NETWORK-04/05/06 판정이 틀어진다."""
    body: dict[str, Any] = {"action": "update", "ca_trust": trust}
    body.update({k: v for k, v in (extra or {}).items() if v is not None})
    server = running_project_server(cfg)
    out: dict[str, Any] = {"ok": False, "session": None, "ca_trust": trust, "server": server or cfg.server_url, "error": None}
    if server is None:
        out["error"] = f"서버 연결 실패 또는 다른 프로젝트의 서버: {cfg.server_url}"
        return out
    try:
        sess = _request(server, "POST", "/api/flows/session", json=body).json()
    except CliError as e:
        out["error"] = str(e)
        return out
    out.update(ok=True, session=sess.get("id") if isinstance(sess, dict) else None)
    return out


def _update_active_session_trust(cfg: ProjectConfig, io: IO, trust: str = "system", extra: dict[str, Any] | None = None) -> bool:
    """활성 캡처 세션 ca_trust 갱신과 결과 한 줄 (ca install --confirm 성공 후 system, ca check --ssh·--db 확인 또는 --yes 뒤 system|none).
    서버가 없거나 거부하면 안내만 하고 False."""
    rec = _record_session_trust(cfg, trust, extra)
    if not rec["ok"]:
        io.say(f"활성 세션 갱신 생략 ({rec['error']}) → {_session_update_hint(running_project_server(cfg), trust)}", soft_wrap=True)
        return False
    io.say(f"활성 캡처 세션 갱신: {rec['session']} ca_trust={trust}")
    return True


def cmd_ca_install(args: argparse.Namespace, io: IO) -> int:
    if not args.dry_run and not args.confirm:
        raise CliError("--dry-run (스크립트·전제 조건 확인, 토큰 발급) 또는 --confirm TOKEN 지정")
    cfg, adb = _android_only(args)
    dp = _deviceproxy_module()
    identity, _path = _ca_identity_for(cfg, args.file)
    evidence = _evidence_dir(cfg)
    if args.dry_run:
        result = dp.android_ca_dry_run(adb, identity, evidence_dir=evidence)
        if args.json:
            io.json(result)
            return 0 if result.get("ok") else 1
        _print_lines(io, result.get("lines") or [])
        io.say("주입 스크립트 (기기에서 su 로 실행 예정, 아직 미실행):", style="bold")
        io.raw(result.get("script") or "")
        return 0 if result.get("ok") else 1
    try:
        result = dp.android_ca_install(adb, identity, str(args.confirm), evidence_dir=evidence)
    except ValueError as e:
        raise CliError(str(e)) from e
    result = dict(result, lines=_name_session_server(cfg, result.get("lines") or []))
    if args.json:
        io.json(result)
        return 0 if result.get("ok") else 1
    _print_lines(io, result["lines"], soft_wrap=True)
    if result.get("ok"):
        _update_active_session_trust(cfg, io, "system", {"ca_hash": identity.hash, "ca_fingerprint": identity.sha256})     # 주입 뒤 저장소 확인을 통과한 CA
        return 0
    return 1


def cmd_ca_uninstall(args: argparse.Namespace, io: IO) -> int:
    cfg, adb = _android_only(args)
    dp = _deviceproxy_module()
    result = dp.android_ca_uninstall(adb, evidence_dir=_evidence_dir(cfg))
    if args.json:
        io.json(result)
        return 0 if result.get("ok") else 1
    _print_lines(io, result.get("lines") or [])
    return 0 if result.get("ok") else 1


# --------------------------------------------------------------------------- 명령: dump (앱 파일·메모리)

def cmd_dump(args: argparse.Namespace, io: IO) -> int:
    kind = getattr(args, "dump_cmd", None)
    args.project = getattr(args, "project", None) or args.dump_project         # -p 를 종류 앞에 적은 경우
    args.json = getattr(args, "json", False) or args.dump_json
    if not kind:
        return _dump_overview(args, io)
    from .dump import DumpError
    from .dump.runner import DumpOptions, run_dump
    from .dump.store import DUMP_DIR, MANIFEST

    cfg = _load_cfg(args)
    if str(cfg.target.device or "") == "demo":
        raise CliError("시뮬레이션 프로젝트는 덤프 미지원 → 실제 기기를 연결한 프로젝트 파일 지정 (-p)")
    options = DumpOptions(kind=kind, process=getattr(args, "process", None), max_mb=args.max_mb, everything=getattr(args, "all", False),
                          external=getattr(args, "external", False), search=list(getattr(args, "search", None) or []),
                          patterns=list(getattr(args, "hex", None) or []), markers=getattr(args, "markers", False),
                          save=getattr(args, "save", False), deep=getattr(args, "deep", False), names=list(getattr(args, "names", None) or []))
    def say(line: str) -> None:                         # 앱이 정한 이름이 든 문구: 줄을 끼워 넣지 못하게 한 줄로 표시
        if args.json:
            io.note(single_line(line))
        else:
            io.say(single_line(line), soft_wrap=True)
    def show(path: Path, manifest: dict[str, Any]) -> None:
        if args.json:
            io.json({**manifest, "path": str(path)})
        else:
            _print_dump(io, path, manifest, args)
        io.raw_values()
    evidence, opened = _evidence_dir(cfg), []
    if problem := known.Keeper.of(cfg).fill():          # 등록한 값도 --markers 의 검색 목록에 넣는다
        io.warn(problem)
    try:
        store, manifest = run_dump(cfg, options, evidence, say, adb=_project_adb(cfg) if cfg.target.platform == "android" else None, opened=opened.append)
    except DumpError as e:
        raise CliError(str(e)) from e
    except KeyboardInterrupt:                           # Ctrl-C 로 멈춰도 그때까지 찾은 값과 저장한 파일을 보인다
        folder = Path(evidence).absolute() / DUMP_DIR / opened[0] if opened else None
        if folder and (folder / MANIFEST).is_file():
            show(folder, json.loads((folder / MANIFEST).read_text(encoding="utf-8")))
        raise
    show(store.path, manifest)
    if manifest["error"]:
        io.error(manifest["error"] + (" (저장한 파일은 유지)" if manifest["files"] else ""))
        return 1
    return 0


def _dump_overview(args: argparse.Namespace, io: IO) -> int:
    """종류를 생략한 dump: 쓸 수 있는 종류와 최근 결과. 증적 폴더만 읽으므로 기기와 서버가 없어도 된다."""
    if not args.project and not Path(DEFAULT_PROJECT_FILE).exists():
        raise CliError("dump 하위 명령 필요: files, memory, dex, module, keychain (xraygun dump --help) → 최근 결과를 보려면 -p 로 프로젝트 파일 지정")
    from .dump.service import DumpService

    cfg = _load_cfg(args)
    cfg.target.evidence_dir = _evidence_dir(cfg)
    service = DumpService(cfg)
    state = service.status()
    data = {"kinds": state["kinds"], "reason": state["reason"], "dumps": service.dumps()}
    target = {"platform": cfg.target.platform, "package": cfg.target.package, "folder": str(Path(cfg.target.evidence_dir).absolute() / "dump")}
    if args.json:
        io.json({**target, **data})
        return 0
    server = running_project_server(cfg)
    page = io.new_page(args)
    cli_views.dumps(page, _get_json(server, "/api/snapshot") if server else None, target, data)
    io.page(page)
    return 0


def _print_dump(io: IO, path: Path, manifest: dict[str, Any], args: argparse.Namespace | None = None) -> None:
    page = io.new_page(args)
    cli_views.dumped(page, str(manifest.get("kind") or ""), str(path), manifest)
    io.page(page)
    if manifest["files"]:
        io.warn("주의: 덤프 파일은 앱의 원본 값(자격증명·개인정보 포함) → 점검 종료 후 삭제, 저장소·보고서에 첨부 금지")


CA_HANDLERS: dict[str, Callable[[argparse.Namespace, IO], int]] = {
    "hash": cmd_ca_hash, "check": cmd_ca_check, "push": cmd_ca_push, "install": cmd_ca_install, "uninstall": cmd_ca_uninstall,
}


def cmd_ca(args: argparse.Namespace, io: IO) -> int:
    return _dispatch_group("ca", CA_HANDLERS, args, io)


# --------------------------------------------------------------------------- 파서

def _add_project_options(sp: argparse.ArgumentParser, *, demo: bool = True) -> None:
    g = sp.add_mutually_exclusive_group()
    g.add_argument("-p", "--project", metavar="FILE", help=f"프로젝트 설정 파일 (기본 {DEFAULT_PROJECT_FILE})")
    if demo:
        g.add_argument("--demo", nargs="?", const="android", type=_demo_platform, metavar="PLATFORM",
                       help="시뮬레이션 프로젝트 사용 (android | ios, 값 생략 시 android; 뒤에 파일·이름 인자가 오면 플랫폼을 명시)")


def _add_server_option(sp: argparse.ArgumentParser) -> None:
    sp.add_argument("--server", default=DEFAULT_SERVER, metavar="URL", help=f"서버 주소 (기본 {DEFAULT_SERVER})")


def _add_serve_options(sp: argparse.ArgumentParser) -> None:
    _add_project_options(sp)
    sp.add_argument("--host", default=None,
                    help=f"바인드 호스트 (기본: 설정 파일 server.host 또는 {DEFAULT_HOST}; 0.0.0.0 지정 시 네트워크 전체에 인증 없이 노출)")
    sp.add_argument("--port", type=int, default=None, help=f"포트 (기본: 설정 파일 server.port 또는 {DEFAULT_PORT})")
    sp.add_argument("--no-run-on-start", action="store_true", help="시작 시 자동 점검 1회 실행 생략")


def build_parser() -> argparse.ArgumentParser:
    p = _Parser(prog="xraygun",
                description="모바일 앱 취약점 진단 체크리스트 실시간 모니터링 도구 "
                            "(OWASP MASVS v2.1.0 / MASWE v1.0.0 / MASTG v2.0.0 / Mobile Top 10 2024)")
    p.add_argument("--version", action="version", version=f"xraygun {__version__}", help="버전 출력 후 종료")
    sub = p.add_subparsers(dest="command", metavar="명령")

    sp = sub.add_parser("init", help="프로젝트 설정 템플릿(xraygun.yaml) 생성")
    sp.add_argument("-o", "--output", default=DEFAULT_PROJECT_FILE, metavar="FILE", help=f"출력 파일 (기본 {DEFAULT_PROJECT_FILE})")
    sp.add_argument("--name", default="앱 취약점 진단", help="프로젝트 이름")

    sp = sub.add_parser("serve", help="엔진 + REST/WebSocket API + 웹 대시보드 서버 실행")
    _add_serve_options(sp)

    sp = sub.add_parser("start", help="단일 프로세스: 엔진 + 대시보드 서버 + TUI")
    _add_serve_options(sp)

    sp = sub.add_parser("tui", help="실행 중인 서버에 TUI 로 접속")
    _add_server_option(sp)

    sp = sub.add_parser("watch", help="이벤트 스트림을 한 줄씩 출력 (기록, CI 용)")
    _add_server_option(sp)
    sp.add_argument("--level", default="info", choices=LOG_LEVELS, help="출력 최소 레벨 (info < ok < warn < fail < error)")
    sp.add_argument("--timeout", type=_seconds, default=None, metavar="SEC", help="지정 시간(초) 경과 후 종료 (기본: 무제한)")

    sp = sub.add_parser("status", help="점검 결과 요약 (--group, --status, --wide 는 항목 표)")
    _add_server_option(sp)
    sp.add_argument("--group", help="항목 표: 그룹 ID 필터 (쉼표 구분)")
    sp.add_argument("--status", help="항목 표: 상태 필터 (pass|fail|review|pending|na|error|running 또는 한글 표시명)")
    sp.add_argument("--wide", action="store_true", help="항목 표: 비고 전체 표시 (기본: 한 줄로 말줄임)")
    sp.add_argument("--json", action="store_true", help="스냅샷 JSON 출력 (--group, --status 는 items 에 적용)")

    sp = sub.add_parser("vulns", help="판정별 항목 목록 (기본: 취약)")
    sp.add_argument("status", nargs="?", default="fail", metavar="STATUS", help="fail|review|pass|na|pending|error|running|all 또는 한글 표시명 (기본 fail)")
    _add_server_option(sp)
    sp.add_argument("--group", help="그룹 ID 필터 (쉼표 구분)")
    _add_full(sp, "값을 줄이지 않고 끝까지 표시")
    _add_json(sp)

    sp = sub.add_parser("vuln", help="항목 하나: 무슨 취약점이고 왜 취약한지, 찾은 근거, 고치는 방법")
    sp.add_argument("item", metavar="ITEM", help="항목 ID (예: STORAGE-01)")
    _add_server_option(sp)
    _add_full(sp, "값을 줄이지 않고 끝까지 표시, 점검 조건 포함")
    _add_json(sp)

    sp = sub.add_parser("store", help="앱이 저장한 값을 표로 (저장소 생략 시 목록, --all 은 모든 값을 한 목록으로)")
    sp.add_argument("store", nargs="?", metavar="STORE", help="저장소 이름 (예: prefs, db, log). 이름은 xraygun store 로 확인")
    sp.add_argument("table", nargs="?", metavar="TABLE", help="파일이나 표 이름 (예: auth.xml, users). 일부만 적어도 됨")
    _add_server_option(sp)
    sp.add_argument("--all", action="store_true", help="모든 저장소의 값을 한 목록으로 (저장소를 지정하면 그 저장소만). 파일로 넘기면 값마다 한 줄")
    sp.add_argument("--exposed", "--marked", action="store_true", help="표시된 값이 있는 행만 (도구가 찾은 값, 직접 민감 표시한 값)")
    sp.add_argument("--find", metavar="TEXT", help="이 글자가 든 행만 (저장소를 생략하면 모든 저장소에서 찾기)")
    _add_full(sp, f"모든 행과 값을 끝까지 표시 (기본: 표마다 {STORE_ROWS}행, --all 은 {STORE_ALL_ROWS}행)")
    sp.add_argument("--csv", metavar="FILE", help="표 하나를 CSV 파일로 저장")
    sp.add_argument("--watch", action="store_true", help="앱을 쓰는 동안 새로 생기거나 바뀐 행을 이어서 출력 (Ctrl+C 로 종료)")
    sp.add_argument("--timeout", type=_seconds, default=None, metavar="SEC", help="--watch 종료 시간(초, 기본 무제한)")
    sp.add_argument("--refresh", action="store_true", help="기기에서 다시 읽은 뒤 표시")
    _add_json(sp, "JSON 출력 (모든 행과 값 전체, --watch 는 행마다 한 줄)")

    sp = sub.add_parser("manual", help="직접 확인할 것: 수동 점검표의 항목, 도구가 읽지 못하는 저장소([수동])의 경로와 탐색 방법")
    sp.add_argument("entry", nargs="?", metavar="N", help="저장소의 번호나 이름, 또는 점검 항목 ID (생략 시 목록)")
    _add_server_option(sp)
    sp.add_argument("--result", choices=("fail", "review", "pass", "none"), help="저장소를 직접 확인한 결과 저장 (none 은 지우기). 점검 항목의 결과는 xraygun set 으로 저장")
    sp.add_argument("--note", metavar="TEXT", help="결과와 함께 남길 비고")
    _add_json(sp)

    sp = sub.add_parser("set", help="수동 판정 설정")
    sp.add_argument("item", metavar="ITEM", help="항목 ID")
    sp.add_argument("status", metavar="STATUS", help="pass|fail|review|na|pending 또는 양호|취약|확인필요|해당없음|미점검")
    sp.add_argument("--note", default=None, help="비고")
    sp.add_argument("--by", default="cli", help="판정자 표기 (기본 cli)")
    _add_server_option(sp)

    sp = sub.add_parser("note", help="항목 비고 입력")
    sp.add_argument("item", metavar="ITEM", help="항목 ID")
    sp.add_argument("text", metavar="TEXT", help="비고 내용")
    sp.add_argument("--by", default="cli", help="작성자 표기 (기본 cli)")
    _add_server_option(sp)

    sp = sub.add_parser("run", help="자동 점검 실행")
    sp.add_argument("items", nargs="*", metavar="ITEM", help="항목 ID (생략 시 --all 필요)")
    sp.add_argument("--all", action="store_true", help="자동 점검이 있는 전체 항목 실행")
    sp.add_argument("--include-locked", action="store_true", help="수동 판정 고정 항목도 포함 (잠금 해제)")
    _add_server_option(sp)

    sp = sub.add_parser("report", help="보고서 저장 (Markdown / JSON)")
    sp.add_argument("-o", "--output", metavar="FILE", help="출력 파일 (생략 시 표준 출력)")
    sp.add_argument("--format", default="md", choices=("md", "json"), help="보고서 형식 (기본 md)")
    sp.add_argument("--sections", metavar="ID,...", help="Markdown 보고서에 넣을 절 (기본 전체): " + ", ".join(f"{k}({v})" for k, v in SECTIONS.items()))
    _add_server_option(sp)

    sp = sub.add_parser("items", help="체크리스트 항목과 표준 매핑 나열 (오프라인)")
    _add_project_options(sp)
    sp.add_argument("--checklist", metavar="NAME_OR_PATH", help="체크리스트 이름 또는 YAML 경로 (프로젝트 설정 대신 사용)")
    sp.add_argument("--group", help="그룹 ID 필터 (쉼표 구분)")
    sp.add_argument("--platform", choices=("android", "ios"), help="플랫폼 필터")
    sp.add_argument("--json", action="store_true", help="JSON 출력")

    sp = sub.add_parser("checks", help="자동 점검 플러그인 목록")
    sp.add_argument("--json", action="store_true", help="JSON 출력")

    sp = sub.add_parser("checklists", help="내장 체크리스트 목록")
    sp.add_argument("--json", action="store_true", help="JSON 출력")

    sp = sub.add_parser("standards", help="표준 ID 조회 (MASVS / MASWE / MASTG / Mobile Top 10)")
    sp.add_argument("ids", nargs="+", metavar="ID", help="예: MASVS-STORAGE-1 MASWE-0006 MASTG-TEST-0226 M9")
    sp.add_argument("--json", action="store_true", help="JSON 출력")

    sp = sub.add_parser("pull", help="Android: 기기에서 APK 추출 (선택: apktool/jadx 디컴파일) 후 설정 값 안내, --list 로 설치 패키지 조회")
    _add_project_options(sp)
    sp.add_argument("--list", action="store_true", help="설치된 서드파티 패키지 목록(pm list packages -3)만 출력 (target.package 선택용)")
    sp.add_argument("--out", metavar="DIR", help="추출 디렉터리 (기본 <프로젝트>/.xraygun/apk)")
    sp.add_argument("--decompile", action="store_true",
                    help="apktool / jadx 가 있으면 base.apk 와 feature split 을 디컴파일 (split_config.* 제외)")
    sp.add_argument("--update", action="store_true", help="설정 파일의 target.apk/manifest/source_dir(/extra.manifests) 자동 갱신")
    sp.add_argument("--json", action="store_true", help="JSON 출력 (--list 결과 또는 추출·artifact 정보)")

    sp = sub.add_parser("doctor", help="도구 설치 여부와 기기 연결 상태 점검 (후킹·트래픽 구성 요소 포함)")
    _add_project_options(sp)
    sp.add_argument("--json", action="store_true", help="JSON 출력")

    cli_devices.add_parser(sub, _add_project_options)
    cli_values.add_parser(sub, _add_project_options)
    cli_ssh.add_parser(sub, _add_project_options)
    _add_hooks_parser(sub)
    _add_flows_parser(sub)
    _add_proxy_parser(sub)
    _add_ca_parser(sub)
    _add_dump_parser(sub)
    return p


def _add_json(sp: argparse.ArgumentParser, help_text: str = "JSON 출력") -> None:
    sp.add_argument("--json", action="store_true", help=help_text)


def _add_full(sp: argparse.ArgumentParser, help_text: str) -> None:
    sp.add_argument("--full", action="store_true", help=help_text)


def _add_hooks_parser(sub: Any) -> None:
    hooks = sub.add_parser("hooks", help="후킹 스크립트 관리·Frida 세션 제어 (init/list/lint/new/run 은 오프라인, 나머지는 --server)")
    hs = hooks.add_subparsers(dest="hooks_cmd", metavar="하위 명령", parser_class=_Parser)

    sp = hs.add_parser("init", help="hooks/ 디렉터리 + README.md + example_observe.js.disabled 생성 (덮어쓰지 않음)")
    _add_project_options(sp, demo=False)

    sp = hs.add_parser("list", help="스크립트 목록: 이름 · 출처 · 모드 · 플랫폼 · 항목 · autorun · 검증")
    _add_project_options(sp)
    sp.add_argument("--builtin", action="store_true", help="내장 스크립트 전체 (플랫폼 필터·프로젝트 스크립트 제외)")
    _add_json(sp)

    sp = hs.add_parser("lint", help="머리말·구문(compile_script)·Frida 17 호환 검사 (오류 시 종료 코드 1)")
    _add_project_options(sp)
    sp.add_argument("files", nargs="*", metavar="FILE", help="검사할 스크립트 파일 (생략 시 프로젝트 hooks/ 전체)")
    sp.add_argument("--builtin", action="store_true", help="내장 스크립트도 검사")
    _add_json(sp)

    sp = hs.add_parser("new", help="템플릿으로 새 스크립트 생성 (hooks/NAME.js)")
    sp.add_argument("name", metavar="NAME", help="스크립트 이름 ([a-z][a-z0-9_]{1,63})")
    _add_project_options(sp, demo=False)
    sp.add_argument("--platform", choices=("android", "ios", "both"), default="both", help="대상 플랫폼 (기본 both)")
    sp.add_argument("--items", default="", metavar="ID,...", help="연결할 항목 ID (예: STORAGE-01,CRYPTO-01)")
    sp.add_argument("--mode", choices=("custom", "observe"), default="custom", help="스크립트 모드 (기본 custom)")
    sp.add_argument("--template", choices=HOOK_TEMPLATES, default="basic", help="템플릿 (기본 basic)")

    sp = hs.add_parser("run", help="서버 없이 부착 → 관찰 → 요약 표 (증적: evidence_dir/hooks/<session>/)")
    _add_project_options(sp)
    sp.add_argument("--script", action="append", metavar="REF", help="부착 후 적용할 스크립트 참조 (반복 가능)")
    sp.add_argument("--duration", type=_seconds, default=HOOKS_RUN_DURATION, metavar="SEC", help=f"관찰 시간(초, 기본 {HOOKS_RUN_DURATION})")
    sp.add_argument("--mode", choices=("attach", "spawn"), default=None, help="부착 방식 (기본: hooks.mode)")
    _add_json(sp)

    sp = hs.add_parser("status", help="후킹 세션 상태 (GET /api/hooks)")
    _add_server_option(sp)
    _add_json(sp)

    for name, help_text in (("attach", "부착 요청"), ("restart", "새 세션 시작 (관측 버퍼 초기화, 이전 증적 보존)")):
        sp = hs.add_parser(name, help=help_text)
        sp.add_argument("--mode", choices=("attach", "spawn"), default=None, help="부착 방식 (기본: hooks.mode)")
        _add_server_option(sp)
        _add_json(sp)

    sp = hs.add_parser("detach", help="분리 요청")
    _add_server_option(sp)
    _add_json(sp)

    sp = hs.add_parser("import", help="이전 세션(hooks/<id>/)의 관측을 현재 버퍼에 병합")
    sp.add_argument("session_id", metavar="SESSION_ID", help="후킹 세션 id (hk-…)")
    _add_server_option(sp)
    _add_json(sp)

    sp = hs.add_parser("load", help="스크립트 적용 (이미 적용된 스크립트는 재적용; technique 스크립트는 관련 항목 판정 보류)")
    sp.add_argument("name", metavar="NAME", help="스크립트 이름 또는 참조 (builtin:NAME, custom/FILE.js)")
    sp.add_argument("--param", action="append", metavar="K=V", help="스크립트 파라미터 (반복 가능, 값은 JSON 허용)")
    sp.add_argument("--yes", action="store_true", help="probe 모드 스크립트의 확인 질의 생략 (hooks probe --yes 와 같은 질의)")
    _add_server_option(sp)
    _add_json(sp)

    sp = hs.add_parser("unload", help="스크립트 해제")
    sp.add_argument("name", metavar="NAME", help="스크립트 이름")
    _add_server_option(sp)
    _add_json(sp)

    sp = hs.add_parser("probe", help="hook_detection_probe_<platform> 즉시 적용 (확인 질의)")
    sp.add_argument("--yes", action="store_true", help="확인 질의 생략")
    _add_server_option(sp)
    _add_json(sp)

    sp = hs.add_parser("events", help="후킹 이벤트 조회 (--follow 로 실시간)")
    _add_server_option(sp)
    sp.add_argument("--script", metavar="NAME", help="스크립트 필터")
    sp.add_argument("--item", metavar="ID", help="항목 필터")
    sp.add_argument("--kind", choices=("evidence", "finding", "verdict", "log", "file", "progress", "hello"), help="종류 필터")
    sp.add_argument("--since", type=int, default=0, metavar="SEQ", help="이 seq 이후만")
    sp.add_argument("--limit", type=int, default=100, metavar="N", help="최대 건수 (기본 100)")
    sp.add_argument("--follow", action="store_true", help="WS hook_events 이벤트를 실시간 출력")
    sp.add_argument("--timeout", type=_seconds, default=None, metavar="SEC", help="--follow 종료 시간(초, 기본 무제한)")
    _add_json(sp)

    for name, help_text in (("pin", "후킹 이벤트를 항목의 수동 지정 증적으로 기록"), ("unpin", "수동 지정 증적 해제")):
        sp = hs.add_parser(name, help=help_text)
        sp.add_argument("seq", type=int, metavar="SEQ", help="이벤트 seq")
        sp.add_argument("--item", required=True, metavar="ID", help="항목 ID")
        sp.add_argument("--session", metavar="ID", help="후킹 세션 id (기본: 현재 세션)")
        if name == "pin":
            sp.add_argument("--note", default=None, help="비고")
        _add_server_option(sp)
        _add_json(sp)


def _add_flows_parser(sub: Any) -> None:
    flows = sub.add_parser("flows", help="프록시 트래픽: 가져오기·목록·통계·호스트·캡처 세션·증적 지정 (import 는 -p/--demo 로 오프라인 가능)")
    fs = flows.add_subparsers(dest="flows_cmd", metavar="하위 명령", parser_class=_Parser)

    sp = fs.add_parser("import", help="HAR / Burp 저장 항목 XML / Burp 로그(실험) / Caido JSON·CSV / .mitm 가져오기")
    sp.add_argument("files", nargs="+", metavar="FILE", help="가져올 파일")
    _add_project_options(sp)
    _add_server_option(sp)
    sp.add_argument("--kind", choices=IMPORT_KINDS, default=None, help="형식 (생략 시 자동 판별)")
    sp.add_argument("--responses", metavar="FILE", help="Burp 로그 응답 파일")
    sp.add_argument("--session", metavar="ID", help="배정할 캡처 세션 id (이미 세션 없이 가져온 파일이면 저장된 기록을 이 세션에 넣음)")
    sp.add_argument("--force", action="store_true", help="같은 내용(sha256 일치)을 이미 가져온 파일도 다시 가져오기 (플로우 중복 계수 주의)")
    _add_json(sp)

    sp = fs.add_parser("list", help="플로우 목록")
    _add_server_option(sp)
    sp.add_argument("--session", metavar="ID", help="세션 필터 (id | unsessioned)")
    sp.add_argument("--host", metavar="H", help="호스트 글롭")
    sp.add_argument("--kind", choices=("http", "websocket", "tls_failed", "tls_ok", "tcp"), help="종류 필터")
    sp.add_argument("--tag", metavar="T", help="플래그 필터")
    sp.add_argument("--attr-min", dest="attr_min", type=float, metavar="F", help="귀속 점수 하한")
    sp.add_argument("--since", metavar="ISO", help="이 시각 이후 (ISO 8601 또는 epoch 초)")
    sp.add_argument("--until", metavar="ISO", help="이 시각 이전 (ISO 8601 또는 epoch 초)")
    sp.add_argument("--q", metavar="TEXT", help="호스트·경로 부분 일치")
    sp.add_argument("--limit", type=int, default=50, metavar="N", help="최대 건수 (기본 50, 상한 500)")
    _add_json(sp)

    sp = fs.add_parser("show", help="플로우 상세")
    sp.add_argument("flow_id", metavar="ID", help="플로우 id")
    _add_server_option(sp)
    sp.add_argument("--body", action="store_true", help="본문 전체 포함 (body=full)")
    _add_json(sp)

    for name, help_text in (("stats", "트래픽 통계"), ("hosts", "호스트 인벤토리")):
        sp = fs.add_parser(name, help=help_text)
        _add_server_option(sp)
        sp.add_argument("--session", metavar="ID", help="세션 필터")
        _add_json(sp)

    sp = fs.add_parser("watch", help="WS flows 이벤트를 한 줄씩 출력")
    _add_server_option(sp)
    sp.add_argument("--session", metavar="ID", help="세션 필터")
    sp.add_argument("--timeout", type=_seconds, default=None, metavar="SEC", help="종료 시간(초, 기본 무제한)")

    sp = fs.add_parser("session", help="캡처 세션 start | stop | update | resume ID | status")
    sp.add_argument("action", choices=("start", "stop", "update", "resume", "status"), help="세션 명령")
    sp.add_argument("session_id", nargs="?", metavar="ID", help="세션 id (resume 필수, update/stop 선택)")
    sp.add_argument("--ca-trust", dest="ca_trust", choices=("auto", "system", "user", "none", "unknown"), default=None,
                    help="CA 신뢰 상태 (auto 는 Android 프로젝트의 ca_file 을 기기에서 확인)")
    sp.add_argument("--transport", choices=("usb", "wifi", "wireguard", "manual"), default=None, help="전송 경로")
    sp.add_argument("--tls-floor-lowered", dest="tls_floor_lowered", action="store_true", help="프록시 최소 TLS 버전 하향 세션 표시")
    sp.add_argument("--tweak", action="append", metavar="TEXT", help="기기 전역 신뢰 변경 (ssl-kill-switch | trust-user-certs-module | 자유 문자열)")
    sp.add_argument("--name", default=None, help="세션 이름")
    sp.add_argument("--note", default=None, help="비고")
    sp.add_argument("--retag", action="store_true",
                    help="update 전용, --ca-trust 와 함께: 다른 CA 신뢰 상태에서 수락된 플로우도 새 값으로 재지정 (같은 단계 플로우일 때만)")
    _add_project_options(sp)
    _add_server_option(sp)
    _add_json(sp)

    sp = fs.add_parser("mark", help="세션 마커 기록 (consent | phase)")
    sp.add_argument("kind", choices=("consent", "phase"), help="마커 종류")
    sp.add_argument("--label", default=None, help="라벨")
    sp.add_argument("--at", default=None, metavar="ISO", help="시각 (기본 현재)")
    _add_server_option(sp)
    _add_json(sp)

    for name, help_text in (("pin", "플로우를 항목의 수동 지정 증적으로 기록"), ("unpin", "수동 지정 증적 해제")):
        sp = fs.add_parser(name, help=help_text)
        sp.add_argument("flow_id", metavar="FLOW_ID", help="플로우 id")
        sp.add_argument("--item", required=True, metavar="ID", help="항목 ID")
        if name == "pin":
            sp.add_argument("--note", default=None, help="비고")
        _add_server_option(sp)
        _add_json(sp)


def _add_proxy_parser(sub: Any) -> None:
    proxy = sub.add_parser("proxy", help="기기 프록시 설정·확인 (Android adb; iOS 는 수동 절차 안내)")
    ps = proxy.add_subparsers(dest="proxy_cmd", metavar="하위 명령", parser_class=_Parser)

    sp = ps.add_parser("status", help="전역 프록시·adb reverse·네트워크별 프록시·도달성 프로브")
    _add_project_options(sp)
    _add_json(sp)

    sp = ps.add_parser("set", help="전역 프록시 설정 (HOST:PORT 또는 --usb [PORT] = adb reverse + 127.0.0.1)")
    sp.add_argument("target", nargs="?", metavar="HOST:PORT", help="프록시 리스너 주소")
    sp.add_argument("--usb", nargs="?", const=0, type=int, metavar="PORT", help="USB 전송 (adb reverse tcp:PORT, 기본 traffic.proxy_listen 포트)")
    _add_project_options(sp)
    _add_json(sp)

    sp = ps.add_parser("clear", help="전역 프록시 해제 (http_proxy=:0 → 키 삭제) + 도구가 등록한 adb reverse 제거")
    _add_project_options(sp)
    _add_json(sp)

    sp = ps.add_parser("probe", help="기기 → 프록시 도달성 프로브 (nc -w 3 HTTP/1.0)")
    sp.add_argument("--host", default=None, metavar="H", help="프록시 호스트 (기본: 전송 방식에 따라 127.0.0.1 또는 proxy_listen)")
    sp.add_argument("--port", default=None, type=int, metavar="P", help="프록시 포트 (기본 proxy_listen 포트)")
    _add_project_options(sp)
    _add_json(sp)

    sp = ps.add_parser("restore", help="device_state.json 기준 복구 (이전 http_proxy 값, reverse 포트)")
    _add_project_options(sp)
    _add_json(sp)

    sp = ps.add_parser("addon-path", help="proxy_addon.py 절대 경로와 프로젝트 설정이 반영된 mitmdump 명령줄")
    sp.add_argument("--phase", choices=("capture", "tls-floor"), default="capture", help="capture | tls-floor (tls_version_client_min=TLS1 추가)")
    sp.add_argument("--listen-host", dest="listen_host", default=None, metavar="HOST", help="리스너 바인드 주소 (Wi-Fi 전송)")
    _add_project_options(sp)
    _add_json(sp)

    sp = ps.add_parser("guide", help="전송·CA·신뢰 사다리 안내 (iOS 는 전부 수동), 호스트 LAN 주소")
    sp.add_argument("--ios", action="store_true", help="iOS 절차")
    sp.add_argument("--tool", choices=("mitmproxy", "burp", "caido"), default=None, help="프록시 도구 (기본 traffic.proxy_tool)")
    _add_project_options(sp)
    _add_json(sp)


def _add_ca_parser(sub: Any) -> None:
    ca = sub.add_parser("ca", help="프록시 CA 식별·기기 신뢰 확인·전송·시스템 저장소 주입 (Android; iOS 는 안내)")
    cs = ca.add_subparsers(dest="ca_cmd", metavar="하위 명령", parser_class=_Parser)

    sp = cs.add_parser("hash", help="subject_hash_old, SHA-256 지문, 주체·발급자·유효기간, CA:TRUE 여부 (PEM/DER)")
    sp.add_argument("file", metavar="FILE", help="CA 인증서 파일")
    _add_json(sp)

    sp = cs.add_parser("check", help="Android: 저장소별 설치 상태; iOS: 수동 확인 안내, --ssh(탈옥 기기)·--db(로컬 사본) 신뢰 저장소 판정")
    sp.add_argument("--file", default=None, metavar="FILE", help="CA 파일 (기본 traffic.ca_file)")
    sp.add_argument("--ssh", default=None, metavar="[USER@]HOST[:PORT]",
                    help="iOS(탈옥): SSH 로 TrustStore.sqlite3 사본을 받아 등록·전체 신뢰 판정 (키·에이전트 인증만, 포트 기본 22)")
    sp.add_argument("--ssh-key", dest="ssh_key", default=None, metavar="PATH", help="SSH 개인 키 파일 (기본: ssh 설정·에이전트)")
    sp.add_argument("--ssh-user", dest="ssh_user", default=None, metavar="USER", help="SSH 사용자 (기본 root, --ssh 의 USER@ 와 같아야 함)")
    sp.add_argument("--db", default=None, metavar="FILE",
                    help="iOS: 백업·파일 시스템 덤프에서 꺼낸 TrustStore.sqlite3 로컬 사본으로 같은 판정 (SSH 불필요, 원본은 읽기만, "
                         "같은 디렉터리의 -wal·-journal 함께 사용)")
    sp.add_argument("--yes", action="store_true",
                    help="iOS 판정(--ssh·--db)이 확정(system·none)이면 확인 질의 없이 활성 캡처 세션 ca_trust 기록 (비대화형 실행용)")
    _add_project_options(sp)
    _add_json(sp)

    sp = cs.add_parser("push", help="<hash>.0 을 /data/local/tmp/, <tool>-ca.cer 를 /sdcard/Download/ 로 push")
    sp.add_argument("--file", default=None, metavar="FILE", help="CA 파일 (기본 traffic.ca_file)")
    _add_project_options(sp)
    _add_json(sp)

    sp = cs.add_parser("install", help="시스템 저장소 tmpfs 주입: --dry-run (토큰 발급) 후 --confirm TOKEN")
    sp.add_argument("--file", default=None, metavar="FILE", help="CA 파일 (기본 traffic.ca_file)")
    sp.add_argument("--dry-run", dest="dry_run", action="store_true", help="스크립트·전제 조건·롤백 출력, 확인 토큰 발급 (10분 유효)")
    sp.add_argument("--confirm", default=None, metavar="TOKEN", help="dry-run 토큰으로 실행")
    _add_project_options(sp)
    _add_json(sp)

    sp = cs.add_parser("uninstall", help="시스템 저장소 주입 해제 (umount -l) 또는 재부팅 안내")
    _add_project_options(sp)
    _add_json(sp)


def _add_dump_parser(sub: Any) -> None:
    dump = sub.add_parser("dump", help="앱 파일·메모리·DEX·네이티브 모듈·Keychain 덤프 (evidence_dir/dump/ 에 저장, 종류 생략 시 최근 결과)")
    dump.add_argument("-p", "--project", dest="dump_project", metavar="FILE", help=f"프로젝트 설정 파일 (기본 {DEFAULT_PROJECT_FILE})")
    dump.add_argument("--json", dest="dump_json", action="store_true", help="JSON 출력")
    ds = dump.add_subparsers(dest="dump_cmd", metavar="종류", parser_class=_Parser)

    def common(name: str, help_text: str) -> argparse.ArgumentParser:
        sp = ds.add_parser(name, help=help_text)
        _add_project_options(sp, demo=False)
        sp.add_argument("--process", metavar="NAME|PID", help="부착할 프로세스 (기본: target.extra.process, 없으면 앱의 메인 프로세스)")
        sp.add_argument("--max-mb", dest="max_mb", type=int, default=None, metavar="N", help="저장 합계 상한 MiB (기본: 종류별 상한)")
        _add_full(sp, "찾은 값과 저장한 파일을 줄이지 않고 모두 표시")
        _add_json(sp)
        return sp

    sp = common("files", "앱 데이터 디렉터리 전체 (Android: adb + run-as/su, iOS: 앱 컨테이너·App Group, Frida 필요)")
    sp.add_argument("--external", action="store_true", help="Android 외부 저장소의 앱 디렉터리 포함 (Android/data, media, obb)")

    sp = common("memory", "메모리 검색·저장 (Frida 필요, 앱 실행 상태)")
    sp.add_argument("--search", action="append", metavar="TEXT", help="메모리에서 찾을 문자열 (반복 가능, UTF-8 과 UTF-16 검색)")
    sp.add_argument("--hex", action="append", metavar="BYTES", help="바이트 패턴 (예: '30 82 ?? ?? 30', 반복 가능)")
    sp.add_argument("--markers", action="store_true", help="등록한 시험 값(xraygun values, traffic.pii_markers) 검색")
    sp.add_argument("--save", action="store_true", help="쓰기 가능한 메모리(힙·스택·익명 구역)를 파일로 저장하고 민감 문자열 검색")
    sp.add_argument("--all", action="store_true", help="--save 에 파일 매핑 포함")

    sp = common("dex", "Android: 메모리에 적재된 DEX 저장 (패킹 해제본 확인용, 지워진 헤더 복구)")
    sp.add_argument("--deep", action="store_true", help="매직이 지워진 DEX 도 헤더 구조로 검색 (느림)")
    sp.add_argument("--all", action="store_true", help="운영체제 DEX 포함")

    sp = common("module", "적재된 네이티브 모듈 저장 (Android: .so 메모리 이미지, iOS: 복호화된 Mach-O)")
    sp.add_argument("names", nargs="*", metavar="NAME", help="모듈 이름 (예: 'libapp*.so', 생략 시 앱이 배포한 모듈 전체)")
    sp.add_argument("--all", action="store_true", help="운영체제 모듈 포함")

    common("keychain", "iOS: 앱이 접근할 수 있는 Keychain 항목 (화면과 파일 모두 원본 값)")


HANDLERS: dict[str, Callable[[argparse.Namespace, IO], int]] = {
    "init": cmd_init, "serve": cmd_serve, "start": cmd_start, "tui": cmd_tui, "watch": cmd_watch,
    "status": cmd_status, "vulns": cmd_vulns, "vuln": cmd_vuln, "store": cmd_store, "manual": cmd_manual, "set": cmd_set, "note": cmd_note, "run": cmd_run, "report": cmd_report,
    "items": cmd_items, "checks": cmd_checks, "checklists": cmd_checklists, "standards": cmd_standards,
    "pull": cmd_pull, "doctor": cmd_doctor, "devices": cli_devices.cmd_devices,
    "hooks": cmd_hooks, "flows": cmd_flows, "proxy": cmd_proxy, "ca": cmd_ca, "dump": cmd_dump, "values": cli_values.cmd_values, "ssh": cli_ssh.cmd_ssh,
}


def _ensure_utf8_streams() -> None:
    """stdout/stderr 가 UTF-8 이 아니면(Windows cp949 콘솔·파이프) UTF-8 + errors=replace 로 재설정해 한글·기호 출력이
    UnicodeEncodeError 로 중단되지 않게 한다. 재설정을 지원하지 않는 스트림(pytest capture 등)은 그대로 둔다."""
    for stream in (sys.stdout, sys.stderr):
        enc = (getattr(stream, "encoding", None) or "").lower().replace("-", "").replace("_", "")
        if enc == "utf8":
            continue
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, AttributeError, OSError, TypeError):
            pass


def main(argv: Sequence[str] | None = None) -> int:
    _ensure_utf8_streams()
    if argv is None and os.name == "posix":
        os.umask(0o077)          # 증적, 통신 기록, 덤프, 보고서에는 앱 데이터의 원문이 있다: 만드는 파일을 실행한 사용자만 읽게 한다 (여기서 띄우는 도구 포함)
    io = IO()
    parser = build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except CliError as e:
        io.error(str(e))
        return 1
    except SystemExit as e:  # --help / --version
        return int(e.code) if isinstance(e.code, int) else 0
    if not args.command:
        parser.print_help()
        return 1
    try:
        code = HANDLERS[args.command](args, io)
        return _exit_on_broken_pipe() if _stdout_closed() else code
    except CliError as e:
        io.error(str(e))
        return 1
    except KeyboardInterrupt:
        io.warn("사용자 중단")
        return 130
    except BrokenPipeError:
        return _exit_on_broken_pipe()
    except Exception as e:  # noqa: BLE001 - adb 오류만 한국어 한 줄로 바꾸고 그 밖의 예외는 그대로 전파
        if isinstance(e, OSError) and _stdout_closed():
            return _exit_on_broken_pipe()
        if _is_adb_error(e):
            io.error(f"adb 명령 실패: {e} → adb devices 로 기기 상태 확인 후 재시도")
            return 1
        raise


def _is_adb_error(exc: BaseException) -> bool:
    """checks.adb.AdbError 판별 (기기 명령이 백엔드 확인 뒤에 실패한 경우: adb reverse/push/settings put). 지연 import."""
    try:
        from .checks.adb import AdbError
    except ImportError:
        return False
    return isinstance(exc, AdbError)


def _stdout_closed() -> bool:
    """남은 출력을 내보내 본다. 읽는 쪽이 먼저 닫은 파이프이면 True (Windows 는 BrokenPipeError 가 아니라 EINVAL 을 낸다)."""
    try:
        sys.stdout.flush()
    except OSError as e:
        if e.errno not in (errno.EPIPE, errno.EINVAL):          # 디스크가 꽉 찬 것 같은 다른 오류는 감추지 않는다
            raise
        return True
    except (ValueError, AttributeError):                       # 이미 닫힌 표준 출력, pythonw 처럼 표준 출력이 없는 실행
        pass
    return False


def _exit_on_broken_pipe() -> int:
    """stdout 파이프가 닫힘 (| head 등): 서버 오류가 아니므로 메시지 없이 종료 코드 0. 인터프리터 종료 시 stdout flush 가
    다시 BrokenPipeError 를 내지 않도록 stdout 을 os.devnull 로 돌린다."""
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
    except (OSError, ValueError, AttributeError):
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
