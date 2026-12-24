# x-raygun

모바일 앱(Android / iOS) 취약점 진단 체크리스트를 실시간으로 점검·모니터링하는 도구. OWASP MASVS v2.1.0, MASWE v1.0.0,
MASTG v2.0.0, Mobile Top 10 2024 에 매핑된 98개 항목을 하나의 점검 엔진이 관리하고, 터미널 TUI 와 웹 대시보드가 같은 엔진
상태를 실시간으로 공유한다. 실기기(Android: adb, iOS: libimobiledevice)와 디컴파일 결과물(APK/IPA), Frida 런타임 계측(루팅·탈옥
기기의 frida-server), 프록시 트래픽(mitmproxy 실시간 애드온, Burp Suite 실시간 전송 확장(`contrib/burp-xraygun-forwarder`)·Caido 실시간 전달
플러그인(`contrib/caido-xraygun-forwarder`), HAR·Burp·Caido 내보내기 파일)을 입력으로 50개 자동 점검 플러그인이 증적을
수집하며, 자동 판정이 어려운 항목은 점검자가 MASTG 절차에 따라 확정한다. 엔진은 기기 연결 상태를 감시하고, 정적 입력 파일의 변경을
감지해 정적 점검을 다시 실행하며, 점검 환경(기기·OS·앱 프로세스)과 아티팩트(APK/IPA 의 sha256·버전)를 리포트에 기록한다.

**별도 후킹 스크립트 저장 → 자동 적용**: 프로젝트의 `hooks/` 디렉터리에 Frida 스크립트(`*.js`)를 저장하고 머리말에 `// @xraygun items: STORAGE-01`
처럼 항목을 적으면 `xraygun hooks lint` 검증을 거쳐 다음 부착 때 자동 적용되고(머리말 `autorun`, observe·custom 기본값), 그 항목에 `hook.observe` 점검
행이 자동 연결되어 스크립트가 보낸 관측·판정 메시지로 대시보드·TUI·리포트의 판정이 갱신된다. 설정 키를 추가할 필요가 없으며 체크리스트 파일도 바꾸지
않는다 (11.3절, 작성 안내 [docs/HOOKS.md](docs/HOOKS.md); 내장 관측 스크립트 59개는 체크리스트 `hook.*` 스펙이 참조).

| 문서 | 내용 |
|---|---|
| [docs/CHECKLIST.md](docs/CHECKLIST.md) | 98개 항목 전체 표(플러그인·주기·시간 상한 포함), 표준 커버리지 매트릭스, 플랫폼 상세 점검 코드 (자동 생성) |
| [docs/SPEC.md](docs/SPEC.md) | 아키텍처, 플러그인 로스터와 결과 규칙, YAML 스키마, 엔진·API·UI/CLI 사양, 후킹·트래픽 서비스 사양(13절), Windows 실행 조건, 표현 규칙 |
| [docs/HOOKS.md](docs/HOOKS.md) | 후킹 스크립트 작성 안내: 머리말 문법, `xr.*` API, 메시지 규약 `xraygun.hook/1`, 마스킹, Frida 17 호환 규칙, 브리지, 템플릿, 작성 예제, 자동 연결, 내장 스크립트 카탈로그, 문제 해결, 실기기 수용 점검 절차 |
| [docs/HANDOFF.md](docs/HANDOFF.md) | 다음 작업자용 인수인계: 설치·시험·갱신 절차, 개발 규칙, 남은 작업 |
| [docs/standards/](docs/standards/) | MASVS 카테고리별 MASWE 약점·MASTG v2 테스트 요약 (`MASVS-STORAGE.md` 등 8개) |

목차

1. [개요와 범위](#1-개요와-범위)
2. [요구 사항과 설치](#2-요구-사항과-설치)
3. [기기 준비](#3-기기-준비)
4. [프로젝트 설정 파일 (xraygun.yaml)](#4-프로젝트-설정-파일-xraygunyaml)
5. [실행 방법](#5-실행-방법)
6. [점검 흐름](#6-점검-흐름)
7. [판정 상태 정의와 집계 규칙](#7-판정-상태-정의와-집계-규칙)
8. [자동 점검 플러그인](#8-자동-점검-플러그인)
9. [체크리스트 구조와 표준 매핑](#9-체크리스트-구조와-표준-매핑)
10. [체크리스트 확장 방법](#10-체크리스트-확장-방법)
11. [플러그인 작성 방법](#11-플러그인-작성-방법)
12. [리포트 형식](#12-리포트-형식)
13. [보안 주의사항](#13-보안-주의사항)
14. [테스트와 개발](#14-테스트와-개발)
15. [라이선스와 출처 고지](#15-라이선스와-출처-고지)

## 1. 개요와 범위

### 1.1 표준과 체크리스트

| 구분 | 내용 |
|---|---|
| 표준 | OWASP MASVS v2.1.0 (24개 컨트롤), MASWE v1.0.0 (78개 약점), MASTG v2.0.0 (테스트 절차), OWASP Mobile Top 10 2024 |
| 체크리스트 | `mobile_masvs_ko` — 8개 그룹(STORAGE, CRYPTO, AUTH, NETWORK, PLATFORM, CODE, RESILIENCE, PRIVACY) 98개 항목, 자동 점검 스펙 278개(주기 89개: 기기 24·후킹 48·트래픽 17, 1회성 189개) |
| 매핑 | 모든 항목이 MASVS 컨트롤 1개, MASWE ID 1개 이상, Mobile Top 10 ID 1개 이상에 매핑. MASVS 24개·MASWE 78개 전부 커버, MASTG v2 테스트 202개 참조 |
| 플랫폼 | Android + iOS 공통 71개, Android 전용 14개, iOS 전용 13개 |
| 방식 | 자동+수동(hybrid) 96개, 수동(manual) 2개(PRIVACY-06, PRIVACY-13). 자동(auto) 단독 항목은 없으며, 기기 빌드 속성(userdebug/eng 의 jdwp 노출 등)에 따라 자동 점검이 확인필요를 돌려줄 수 있는 RESILIENCE-15 도 점검자가 확정하는 hybrid. 모든 hybrid/manual 항목에 MASTG 절차 요약(howto) 포함 |
| 플랫폼 상세 점검 코드 | COMMON-01–10, AND-01–09, IOS-01–09 (28개) 전부 커버 |
| 자동 점검 플러그인 | 50개 — Android 기기(adb) 15, Android 정적(AndroidManifest.xml·res/xml) 9, iOS 기기(libimobiledevice) 4, iOS 정적(Info.plist·entitlements·Mach-O) 7, 공통(소스 패턴·시크릿·SCA·TLS·난독화·SDK 인벤토리) 6, Frida 후킹(`hook.observe`·`hook.probe`) 2, 프록시 트래픽(`flow.cleartext`·`flow.tls`·`flow.pinning`·`flow.sensitive`·`flow.session`·`flow.hosts`·`flow.update`) 7. `adb.device_info`·`ios.device_info` 는 엔진이 시작·기기 재연결 시 1회 실행해 점검 환경(`snapshot["environment"]`)으로 기록하는 진단 플러그인이고, 나머지는 체크리스트 `checks` 스펙(후킹·트래픽은 `hook.*`/`flow.*` 스펙 또는 `hooks/` 스크립트 머리말 `items` 의 자동 연결)으로 항목에 연결된다 (8절) |
| 실시간 모니터링 | 주기(`interval`) 스펙 89개가 59개 항목에 있다 — 기기 폴링 24개(`adb.*`·`ios.*` 동적, 19개 항목: Android 대상 17개·iOS 대상 5개, 10–120초), 후킹 `hook.*` 48개(15–30초), 트래픽 `flow.*` 17개(20–30초). `hook.*`/`flow.*` 는 매 주기 세션 버퍼 전체를 다시 평가하고, 스크립트 판정 메시지·플로우 태그 수신 시에는 2–5초 디바운스로 즉시 재평가한다. 나머지 1회성 스펙은 시작 시·요청 시·입력 변경 시 실행 (7절 실시간 표) |
| 후킹 스크립트 | 프로젝트 `hooks/` 디렉터리의 `*.js` 를 부착 시 자동 적용(머리말 `autorun`)하고 머리말 `items` 의 항목에 `hook.observe` 행을 자동 연결. 내장 관측 스크립트 59개(Android 31, iOS 28; 관측 57, 후킹 탐지 프로브 2)는 체크리스트 `hook.*` 스펙이 참조. 우회(technique) 스크립트는 내장 제공하지 않으며 점검자 스크립트만 수동 적용 (판정 보류 규칙 적용). 메시지 규약 `xraygun.hook/1`, Frida 17.x, 브리지 번들 내장 ([docs/HOOKS.md](docs/HOOKS.md)) |
| 트래픽 분석 | mitmproxy 애드온(`xraygun/proxy_addon.py`)의 실시간 전송(`POST /api/flows`), Burp Suite Montoya 전송 확장(`contrib/burp-xraygun-forwarder`, 애드온과 같은 `xraygun.flow/1` 봉투·마스킹·배치 규칙, Proxy 트래픽의 `response` 이벤트, 실제 Burp·실기기 미검증), Caido 백엔드 플러그인(`contrib/caido-xraygun-forwarder`, 같은 `xraygun.flow/1` 이벤트, Caido 런타임 실기기 미검증)의 실시간 전송(5.17절), HAR 1.2·Burp 저장 항목 XML·Caido JSON/CSV·`.mitm`(mitmproxy 설치 시)·Burp 프로젝트 로그(실험) 가져오기, 감시 디렉터리. 앱 귀속은 세션·리스너·호스트 분류 점수 사다리에 Android 소켓 소유자 UID·WireGuard 앱별 터널·후킹 접속 조인 근거를 더해 판정 대상을 고르고(5.14절), 캡처 세션별 `ca_trust`(none/user/system) 로 피닝 사다리(NETWORK-04/05/06)를 항목별로 평가하며 Android 기기 프록시·CA 설정 도우미(`xraygun proxy`, `xraygun ca`)와 iOS 탈옥 기기 신뢰 저장소 SSH 확인(`xraygun ca check --ssh`)을 제공 |

동작 원칙

- 자동 판정을 신뢰할 수 있으면 `auto`, 자동으로 증적을 모은 뒤 점검자가 확정하면 `hybrid`, 자동화가 불가능하면 `manual`.
- 기기·바이너리·소스 등 입력이 없으면 플러그인은 `skip` 을 반환하고 항목은 `미점검` 으로 남는다. 접근 권한 부족으로 판단할 수 없으면 `확인필요`.
- 기기 연결이 끊기면 기기 플러그인은 오류를 쌓지 않고 보류되며(`기기 미연결 대기`), 재연결 시 자동으로 다시 실행된다.
- 네트워크가 필요한 플러그인(`sca.osv`, `net.tls_scan`)은 실패 시 `확인필요` 로 강등하며 수집한 인벤토리를 증적에 남긴다.
- 플러그인 1회 실행에는 시간 상한(`timeout`, 기본 120초)이 있어 응답 없는 기기·도구가 실행 슬롯을 영구 점유하지 않는다.
- 대시보드는 외부 CDN·웹 폰트를 사용하지 않는다 (격리된 진단망에서 동작).
- 모든 판정 문구는 `<관찰 사실> → <영향/판단>` 형식이며 증적의 민감값은 `mask()` 로 가린다 (13절).
- 후킹(`hook.*`)·트래픽(`flow.*`) 점검은 세션 버퍼 전체를 매 주기 다시 평가한다. 후킹 세션 미부착·플로우 미수신 상태에서는 `skip`(항목은
  `미점검` 유지)을, 우회(technique) 스크립트 적용 중에는 `확인필요`(판정 보류)를 돌려주며, 항목 초기화(`pending`)는 플러그인 상태만 비우고
  관측 버퍼는 유지한다 (7절).
- 내장 후킹 스크립트는 MASTG 동적 테스트가 요구하는 API 호출과 인자(마스킹)만 기록하고 앱 동작을 바꾸지 않는다. 앱의 보호 기능을 무력화하는
  스크립트는 내장 제공하지 않으며, 점검자가 `mode: technique` 로 저장한 스크립트만 수동 적용 대상이다 (관련 항목 판정 보류, 리포트에 적용 구간 기록).

### 1.2 구조

하나의 엔진(`xraygun/engine.py`)이 항목 상태, 이벤트 버스, 주기 스케줄러, 플러그인 실행(동시성·시간 상한), 집계, 기기 연결 감시,
입력 변경 감시, 점검 환경·아티팩트 기록, 상태 파일 영속화(항목 상태 + 플러그인 누적 상태)를 담당하고, 같은 프로세스 안에서 후킹 서비스
(`xraygun/hooks/`, `HookService`, frida.aio)와 트래픽 서비스(`xraygun/flows/`, `FlowService`)를 `EngineBridge` 로 연결한다. 모든 프런트엔드는
엔진의 `snapshot`(전체 상태, `hooks`·`traffic` 키 포함)을 받은 뒤 `item`(항목 변경)·`log`(실시간 로그, `category` hook/flow/device)·`device`(기기
연결 상태·점검 환경)·`hook`(후킹 세션 상태)·`hook_events`(후킹 이벤트 배치)·`flows`(플로우 배치·통계) 이벤트로 갱신되므로, 어느 화면에서 판정을
바꾸든 TUI·대시보드·CLI 가 같은 상태를 본다.

```
   xraygun/checklists/*.yaml       xraygun/checks/*  (50 plugins)        hooks/*.js (프로젝트 후킹 스크립트)
   (98 items, standards mapping)   adb | libimobiledevice | static       xraygun/hooks/builtin/*.js (59 내장)
                 |                 hook.* | flow.*                           |
                 v                          v                                v
      +-----------------------------------------------------------+   +----------------------------+
      |                         Engine                            |   | HookService (frida.aio)    |
      |  item states . event bus . scheduler . aggregation        |   |  frida-server (루팅/탈옥)  |
      |  device monitor . input watch . environment / artifact    |   |  evidence_dir/hooks/<id>/  |
      |  autobind hooks/ . trigger_checks . pin_evidence          |   +----------------------------+
      |  .xraygun/state.json (items + plugin_state). evidence_dir |   | FlowService                |
      +------------------+--------------------------+-------------+   |  POST /api/flows (addon)   |
                         |  snapshot / item / log / device        |   |  imports . capture sessions|
                         |  hook / hook_events / flows            |   |  evidence_dir/flows/       |
             +-----------v-----------+   +----------v----------+   +-------------^--------------+
             |  FastAPI REST + /ws   |   |   InProcessClient   |                 |
             |  + GET /evidence/...  |   |   (xraygun start)   |     mitmdump 애드온 · Burp·Caido 전송 확장
             |  (xraygun serve)      |   |                     |     HAR / Burp XML / Caido 가져오기
             +---+-------------+-----+   +----------+----------+     xraygun proxy / ca (adb)
                 |             |                    |
        +--------v---+  +------v-------+   +--------v--------+
        | web         |  | CLI          |   | Textual TUI     |
        | dashboard   |  | status/set/  |   | (xraygun tui /  |
        | 로그·후킹·  |  | run/report/  |   |  xraygun start) |
        | 트래픽 패널 |  | hooks/flows/ |   | h: 하단 패널    |
        |             |  | proxy/ca ... |   |                 |
        +-------------+  +--------------+   +-----------------+
```

| 실행 형태 | 구성 |
|---|---|
| `xraygun serve` | 엔진 + REST/WebSocket API + 웹 대시보드 + 증적 파일 제공(`/evidence/`) (uvicorn). 다른 터미널에서 `xraygun tui`, `xraygun status` 등이 접속 |
| `xraygun start` | 단일 프로세스: 엔진 + 대시보드 서버 task + TUI (`InProcessClient`). 터미널과 브라우저가 같은 프로세스의 상태를 공유 |
| `xraygun tui` | 실행 중인 서버에 WebSocket 클라이언트로 접속하는 TUI |
| `xraygun status / set / note / run / report / watch` | HTTP/WebSocket 클라이언트 명령 (`--server`, 기본 `http://127.0.0.1:8765`). adb·libimobiledevice 가 없는 PC 에서도 동작 |
| `xraygun items / checks / checklists / standards / doctor / pull / init` | 서버 없이 동작하는 오프라인 명령 |
| `xraygun hooks ...` | 후킹 스크립트 관리·Frida 세션 제어. `init/list/lint/new/run` 은 오프라인(`-p FILE` 또는 `--demo`), `status/attach/detach/restart/import/load/unload/probe/events/pin/unpin` 은 서버 접속 (5.13절) |
| `xraygun flows ...` | 프록시 트래픽. `import` 는 `-p/--demo` 로 오프라인 가능, `list/show/stats/hosts/watch/session/mark/pin/unpin` 은 서버 접속 (5.14절) |
| `xraygun proxy ...`, `xraygun ca ...` | 기기 프록시 설정·확인과 프록시 CA 식별·신뢰 확인·전송·시스템 저장소 주입 (Android adb, 오프라인; iOS 는 수동 절차 안내와 탈옥 기기 SSH 신뢰 저장소 확인) (5.15–5.16절) |

### 1.3 화면

- 웹 대시보드 (다크): [docs/screenshots/dashboard-dark.png](docs/screenshots/dashboard-dark.png)
- 웹 대시보드 (라이트): [docs/screenshots/dashboard-light.png](docs/screenshots/dashboard-light.png)
- 터미널 TUI: [docs/screenshots/tui.png](docs/screenshots/tui.png)
- 재생성 스크립트: `scripts/screenshots/` 의 `dashboard_shot.js`(대시보드, Node Playwright), `tui_shot.py` + `svg2png.js`(TUI) — 절차는 각 파일 머리 주석과 14절 참조

## 2. 요구 사항과 설치

### 2.1 Python 과 패키지

- Python 3.10 이상 (검증 환경: 3.13.18, Linux). `[traffic]` 추가 의존성과 `.mitm` 파일 직접 가져오기는 Python 3.12 이상 (mitmproxy 12 의 요구 조건 `Requires-Python >=3.12`, `pyproject.toml` 의
  `python_version >= '3.12'` 마커); 3.10/3.11 에서는 별도 환경(`pipx install --python 3.12 mitmproxy`)의 `mitmdump -nr` 재생 또는 HAR 내보내기를 쓴다.
- 의존성: `pyyaml`, `fastapi`, `uvicorn[standard]`, `textual`, `httpx`, `websockets` (`rich` 는 textual 의, `watchfiles` 는
  uvicorn[standard] 의 의존성으로 함께 설치). 선언 하한은 `pyyaml>=6.0.2`(6.0·6.0.1 은 CPython 3.13 휠 없음), `fastapi>=0.110`(starlette 0.36),
  `uvicorn[standard]>=0.29`, `textual>=0.80`, `httpx>=0.27`, `websockets>=12` 이며 제품은 이 하한에서 동작한다. 테스트 스위트는 `[dev]` extra 의
  `starlette>=1.7`(TestClient 의 `client=` 인자와 IPv6 Host 해석) 이 필요하고 pip 가 이를 허용하는 fastapi 0.133 이상을 함께 고른다. `watchfiles` 는 입력 변경 감시에 쓰이며 없으면 15초 mtime 폴링으로 대체된다.
- 선택 의존성: `androguard>=4.1` (`apk` extra) — APK 파일에서 AndroidManifest.xml 을 직접 읽을 때 필요. apktool 로 디코딩한
  `manifest` 경로를 지정하면 androguard 없이 동작한다.
- 후킹(Frida): `pip install 'xraygun[hooks]'` (`frida>=17.26,<18`). 런타임 의존성은 `frida` 뿐이며 `frida-tools` 는 필요 없다 (설치하면
  `websockets<14` 로 고정되므로 쓰려면 별도 venv 권장; 설치되어 있으면 브리지 번들의 대체 공급원으로만 쓰인다). 기기의 `frida-server` 는
  호스트 `frida` 와 같은 버전이어야 한다 (3절).
- 트래픽(mitmproxy): `mitmdump`(mitmproxy 12, Python 3.12 이상 인터프리터)는 프로젝트 venv 가 아니라 `pipx install --python 3.12 mitmproxy` 또는
  Python 3.12 이상 별도 venv 에 설치한다. 실시간 전송 애드온
  `xraygun/proxy_addon.py` 는 표준 라이브러리와 mitmproxy 만 쓰므로 어느 환경의 `mitmdump` 에서도 동작한다. `.mitm` 파일을 서버 프로세스에서
  직접 가져오려면 `pip install 'xraygun[traffic]'` (`mitmproxy>=12,<13`; Python 3.12 이상에서만 설치되고 3.10/3.11 에서는 extra 가 비어 있어 `pip install mitmproxy` 도
  `No matching distribution` 으로 실패); 없으면 별도 환경(`pipx install --python 3.12 mitmproxy`)의 `mitmdump -nr saved.mitm -s <애드온>` 재생으로 대체한다.

```bash
git clone https://github.com/g2hsec/x-raygun.git
cd x-raygun
python -m venv .venv
. .venv/bin/activate                 # Windows PowerShell: .\.venv\Scripts\Activate.ps1 (2.4절)
pip install -e .                     # 기본 설치 (xraygun 명령 등록)
pip install -e '.[apk]'              # 선택: androguard (APK 직접 분석)
pip install -e '.[hooks]'            # 선택: frida 17.x (Frida 후킹 서비스, 기기 frida-server 와 동일 버전)
pipx install --python 3.12 mitmproxy  # 선택: mitmdump (mitmproxy 12, Python 3.12 이상, 프로젝트 venv 와 분리된 환경)
pip install -e '.[dev]'              # 선택: pytest, pytest-asyncio, starlette>=1.7 (테스트 스위트 하한)
xraygun --version                    # xraygun 0.1.0
```

### 2.2 외부 도구

플러그인은 아래 도구를 `PATH` 에서 찾는다. 점검 대상 플랫폼에 필요한 도구만 설치하면 된다.

| 도구 | 플랫폼 | 용도 | 미설치 시 영향 |
|---|---|---|---|
| `adb` (Android SDK Platform-Tools) | Android | 기기 연결 감시, 모든 `adb.*` 플러그인, `xraygun pull` | 기기 점검 전체 `미점검`/오류, 기기 상태 `미연결` |
| `apktool` (Java 11 이상 필요) | Android | APK → `AndroidManifest.xml`, `res/xml` 디코딩 (`apktool.yml` 의 targetSdk 포함) | `manifest.*` 입력은 jadx 출력(`resources/AndroidManifest.xml`, `resources/res/xml`) 또는 androguard(`apk` 직접 분석, `res/xml` 규칙 파일 불가)로 대체 |
| `jadx` (Java 11 이상 필요) | Android | APK → Java 소스 복원 | `source.*`, `secrets.scan` 의 소스 입력 생성 불가 |
| `apksigner` (Android SDK Build-Tools, 선택) | Android | `xraygun pull` 의 `artifact.json` 에 서명자 지문(SHA-256, DN, 서명 스킴) 기록 | 서명자 미수집 (artifact.json 의 notes 에 표기) |
| `idevice_id`, `ideviceinfo`, `idevicesyslog`, `idevicescreenshot` (libimobiledevice 1.3.0 또는 master) | iOS | 기기 식별·정보, 시스템 로그, 스크린샷 | iOS 기기 점검 전체 불가 (`idevice_id`, `ideviceinfo` 는 필수) |
| `ideviceinstaller` (1.1.x 또는 1.2.0 이상) | iOS | 설치 앱 목록 (앱 설치 확인, 탈옥 스토어 탐지). 두 버전의 명령 구문을 자동 판별 | `ios.device_info`·`ios.jailbreak_detection` 이 `확인필요`/오류 |
| `pymobiledevice3` (선택, 수동 절차) | iOS 17 이상 | `ios.screenshot` 이 지원하지 않는 iOS 17 이상 기기의 스크린샷 대체 수단 (3.2절). 도구가 직접 호출하지는 않음 | 스크린샷을 기기에서 직접 캡처 |
| `androguard` (Python 패키지) | Android | APK 직접 분석 | `target.apk` 만 지정한 경우 매니페스트 점검 오류 |
| `frida-server` (기기 측, 호스트 `frida` 와 동일 버전 17.x) | Android, iOS | Frida 후킹 서비스(`hook.*`). 루팅 Android 10–15: `frida-server-<버전>-android-<abi>.xz` 를 `/data/local/tmp` 에 push 후 `su` 로 실행 (frida-core 가 adb 서버 경유로 접속, 수동 `adb forward` 불필요). 탈옥 iOS 15–17: build.frida.re 저장소의 Frida 패키지 (usbmuxd 경유). `xraygun doctor` 의 `frida-server (기기)` 행이 도달성·버전 일치를 표시 | 후킹 상태 `분리됨`(frida-server 연결 실패, 30초 주기 자동 재접속), `hook.*` 행 `미점검` |
| `mitmdump` (mitmproxy 12, pipx 또는 별도 venv) | Android, iOS | 실시간 트래픽 전송 애드온(`xraygun proxy addon-path` 가 명령줄 출력), `.mitm` 파일 재생, TLS 하한 하향 단계(`--set tls_version_client_min=TLS1`). Burp Suite 는 전송 확장(다음 행) 또는 내보내기 파일 가져오기(`xraygun flows import`), Caido 는 실시간 전달 플러그인(5.17절) 또는 내보내기 파일 가져오기로 연동 | 실시간 수집 불가 (파일 가져오기·감시 디렉터리만 동작) |
| Burp Suite 2025 계열 + `xraygun-burp-forwarder-0.1.0.jar` (JDK 21·Gradle 8 로 `contrib/burp-xraygun-forwarder` 에서 `gradle jar`) | Android, iOS | Burp Proxy 를 지난 요청·응답의 실시간 전송 (Extensions → Installed → Add, 설정·연결 시험은 `contrib/burp-xraygun-forwarder/README.md`) | Burp 실시간 수집 불가 (Save items XML 가져오기로 대체) |
| `node` 20.6 이상 (선택) | Android, iOS | Caido 전달 플러그인 패키지 빌드(`node contrib/caido-xraygun-forwarder/build.mjs` → `dist/plugin_package.zip`), 플러그인 시험(`tests/test_contrib_caido.py`) | Caido 실시간 전달 불가 (내보내기 파일 가져오기만 동작), 플러그인 시험 skip |
| `ssh`·`scp` (OpenSSH 클라이언트, 선택) | iOS (탈옥) | `xraygun ca check --ssh` 의 신뢰 저장소(`TrustStore.sqlite3`) 사본 수신 (공개 키 인증만, 5.16절) | iOS 전체 신뢰 상태 자동 확인 불가 (화면 확인 후 `xraygun flows session update --ca-trust system\|none` 수동 기록) |

OS 별 설치 명령

```bash
# Debian / Ubuntu
sudo apt install android-tools-adb apktool libimobiledevice-utils ideviceinstaller
# jadx: https://github.com/skylot/jadx/releases 의 zip 을 풀고 bin/ 디렉터리를 PATH 에 추가
# apksigner: Android SDK Build-Tools 의 build-tools/<버전>/ 을 PATH 에 추가 (선택)

# macOS (Homebrew)
brew install --cask android-platform-tools
brew install apktool jadx libimobiledevice ideviceinstaller

# mitmproxy 12 (모든 OS, Python 3.12 이상 인터프리터): 프로젝트 venv 와 분리된 환경에 설치
pipx install --python 3.12 mitmproxy        # 또는 python3.12 -m venv mitm-venv && mitm-venv/bin/pip install mitmproxy

# Windows: 2.4절 (Android 전용, iOS 기기 점검은 WSL2 또는 macOS/Linux)
```

프록시 CA 파일 위치 (`traffic.ca_file`, `xraygun ca check|push|install --file FILE`, `xraygun ca hash FILE`): mitmproxy 는 홈 디렉터리의 `.mitmproxy/mitmproxy-ca-cert.pem`(생략 시 기본값, Windows 는
`%USERPROFILE%\.mitmproxy\mitmproxy-ca-cert.pem`), Burp 는 Proxy 설정에서 내보낸 `cacert.der`, Caido 는 리스너의 `http://<호스트>:8080/ca.crt`.
기기 브라우저로 내려받는 주소는 `xraygun proxy guide` 가 도구별로 출력한다 (mitmproxy `http://mitm.it`, Burp `http://burpsuite`).

### 2.3 설치 확인

```bash
xraygun doctor                 # 도구 설치 여부만 점검 (프로젝트 파일이 없을 때)
xraygun doctor -p xraygun.yaml # 도구 + target.device 의 기기 연결 상태 + 기기 사용자 + 엔진 설정 점검
xraygun doctor --demo ios      # 시뮬레이션 프로젝트 기준 점검
```

출력은 구성 요소별 `설치/미설치`, 기기 행의 `연결됨/미연결`(시뮬레이션 프로젝트는 `연결됨 (시뮬레이션)`) 표와, 미설치·미연결 항목에
대한 조치 안내다. Android 프로젝트에서는 `기기 사용자` 행(`pm list users` 의 사용자 목록과 `target.extra.user` 대조, 3.1절)이,
모든 프로젝트에서는 `기기 모니터` 행(`engine.device_poll` 주기와 `max_parallel`·`watch_inputs` 값)이 추가된다. `경로 / 상세` 열은
표시할 값이 하나라도 있을 때만 나타난다. 대상 플랫폼에 해당하지 않는 도구는 노란색(참고), 해당 플랫폼의 미설치 도구는 빨간색으로
표시된다. 조치 문구는 Linux/macOS 와 Windows 설치 방법을 함께 적고, 표 아래에 `iOS 기기 점검(idevice* 도구)은 macOS/Linux 또는
WSL2 환경에서 수행 (libimobiledevice 공식 Windows 배포본 없음)` 안내가 항상 출력된다. `--json` 으로 기계 처리용 결과(`project`,
`rows`)를 얻는다. 후킹·트래픽 구성 요소 행(`frida`, `브리지 번들`, `frida-server (기기)`, `후킹 스크립트`, `mitmdump`, `프록시 리스너`, `기기 프록시`,
`프록시 CA 신뢰`, `iOS 프록시·CA 안내`, `트래픽 수신`)이 같은 표에 표시되며 `hooks.enabled`/`traffic.enabled` 가 꺼져 있으면 `비활성` 으로만 표기된다.
출력 예는 5.12절.

### 2.4 Windows

지원 범위: Android 점검(`adb.exe`, `apktool.bat`, `jadx.bat` 은 `PATHEXT` 처리로 인식)과 iOS 정적 점검(IPA/`.app` 해석은 순수
Python)은 Windows 네이티브로 동작한다. iOS 기기 점검(`idevice_id` 등 libimobiledevice 도구)은 공식 Windows 배포본이 없어
네이티브로는 지원하지 않으며, WSL2 또는 macOS/Linux 에서 수행한다. 코드에 OS 게이트는 없으므로 PATH 에 서드파티 빌드가 있으면
시도만 하고 결과는 보증하지 않는다.

PowerShell 절차 (Android)

```powershell
py -3.13 -m venv .venv
Set-ExecutionPolicy -Scope Process Bypass        # Activate.ps1 실행 정책 (현재 세션만)
.\.venv\Scripts\Activate.ps1
pip install -e '.[apk]'
$env:PYTHONUTF8 = "1"                            # 권장: 외부 도구 호출·파일명까지 UTF-8 로 고정 (setx PYTHONUTF8 1 로 영구화)
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$env:Path += ";C:\platform-tools;C:\apktool;C:\jadx\bin"   # Java 11 이상(apktool·jadx)도 PATH 에 필요
adb start-server
xraygun doctor -p xraygun.yaml
xraygun serve -p xraygun.yaml --port 9000
xraygun pull -p xraygun.yaml --decompile --update
xraygun watch --level warn | Tee-Object -FilePath session.log  # PowerShell 5.1 의 Tee-Object 는 UTF-16LE 로 저장 (7 이상은 UTF-8)
xraygun report -o report.md                      # 파일 저장은 리다이렉션 대신 -o 사용 (UTF-8 고정)
xraygun note STORAGE-01 '비고 $ 포함 문자열'      # 큰따옴표 안의 $ 는 변수로 확장되므로 작은따옴표 사용
```

- `xraygun` 명령이 PATH 에 없으면(venv 미활성화, pip `--user` 설치의 Scripts 경로 누락) `py -m xraygun …`(Windows) 또는 `python -m xraygun …` 로 같은 CLI 를
  실행한다 (`xraygun/__main__.py`).
- `xraygun.yaml` 의 Windows 경로는 작은따옴표(`apk: 'C:\work\app.apk'`) 또는 슬래시(`apk: C:/work/app.apk`)로 적는다. 큰따옴표 안의
  `\w` 는 YAML 이스케이프 오류가 된다.
- 콘솔·파이프 출력은 시작 시 UTF-8 로 재설정되고(`_ensure_utf8_streams`, cp949 콘솔에서도 `UnicodeEncodeError` 없음), adb·idevice
  도구의 출력은 로캘과 무관하게 UTF-8 로 디코딩되므로 한글 로그·shared_prefs 증적과 한글 민감 패턴(비밀번호, 주민등록번호 등)이
  유지된다. `PYTHONUTF8=1` 은 외부 도구에 넘기는 경로·인자까지 고정하는 권장 설정이다.
- 포트 사전 검사(`serve`/`start`)는 Windows 에서 `SO_EXCLUSIVEADDRUSE` 로 수행해 다른 프로세스가 듣는 포트를 `포트 사용 중` 으로
  보고한다 (`SO_REUSEADDR` 는 Windows 소켓 의미론에서 사용 중 포트에도 바인드를 허용).
- 상태 파일(`state.json`)은 tmp 작성 후 교체 방식이며, 편집기·백신의 파일 잠금으로 교체가 실패하면 0.2초 간격 3회 재시도 후
  경고 로그(`상태 파일 저장 실패 (...) → 3회 재시도 후 보류, 다음 저장 시점에 재시도`)를 남기고 계속 동작한다.
- `apktool.bat`·`jadx.bat` 은 `cmd.exe` 를 거쳐 실행되므로 APK·출력 경로에 cmd 메타문자(`&`, `^`, `%`, 느낌표)와 공백이 없는 디렉터리를 쓴다. Windows 의
  `shutil.which` 는 현재 디렉터리를 PATH 보다 먼저 찾으므로 점검 대상(디컴파일 결과물 등) 디렉터리 안에서 명령을 실행하지 않는다.
- TUI(`xraygun start`, `xraygun tui`)는 Windows Terminal 등 VT 지원 콘솔에서 실행한다 (PowerShell ISE·리다이렉션 환경 비대상).
  `--demo` 는 동작하나 `sh` 가 없으면 DemoAdb 의 기기 셸 스크립트 구문 검사가 생략된다.
- 후킹: `pip install 'xraygun[hooks]'` 는 Windows x64 CPython 용 frida 휠을 설치한다. Android 는 adb 서버(`adb.exe`)를 통해, iOS 는 iTunes 또는
  Apple Devices 앱이 설치하는 Apple Mobile Device Support(usbmuxd) 서비스를 통해 기기에 닿으므로 iOS 후킹에는 libimobiledevice 가 필요 없다.
  `hook.*` 행은 후킹 서비스가 부착되면 실행되고 `ios.*` 동적 행만 `기기 미연결 대기` 로 남는다 (WSL2 로 보완). `xraygun hooks lint` 의 구문 검사
  (`frida.attach(0)`)가 불가한 환경에서는 `구문 검사 생략 (frida.attach(0) 불가: …) → 정규식 검사만 수행` 으로 계속한다.
- 트래픽: `mitmdump.exe`(mitmproxy.org 설치 프로그램 또는 `pipx install --python 3.12 mitmproxy`)를 PATH 에 두고 `xraygun proxy addon-path` 가 출력하는 명령을
  그대로 쓴다. 프록시 CA 기본 경로는 `%USERPROFILE%\.mitmproxy\mitmproxy-ca-cert.pem`. `xraygun ca install` 의 주입 스크립트는 기기 셸에서만
  실행되므로 호스트 openssl 이 필요 없고, 증적 참조 경로(`hooks/<세션>/…`, `flows/flows.jsonl`)는 POSIX 구분자로 저장된다. `doctor` 의 모든
  Android 행 조치 문구에는 `Windows:` 절이 있다.

WSL2 + usbipd-win (Linux 경로를 그대로 쓰는 가장 안전한 구성, iOS 기기 점검도 가능)

```powershell
# Windows (관리자 PowerShell, 1회)
winget install usbipd
usbipd list                                      # 기기의 BUSID 확인
usbipd bind --busid <BUSID>                      # 공유 등록 (관리자, 1회)
usbipd attach --wsl --busid <BUSID>              # WSL2 에 전달 (재연결마다)
```

```bash
# WSL2 (Ubuntu)
sudo apt install android-tools-adb apktool libimobiledevice-utils ideviceinstaller usbmuxd
adb devices                                      # 기기에서 USB 디버깅 허용을 다시 승인
xraygun serve -p xraygun.yaml                    # WSL2 localhost 포워딩으로 Windows 브라우저에서 http://127.0.0.1:8765 접속
```

- 대안: Windows 측에서 `adb -a nodaemon server start` 로 adb 서버를 띄우고 WSL2 에서 `ADB_SERVER_SOCKET=tcp:<Windows IP>:5037` 환경
  변수를 지정한다 (양측 adb 버전 일치 필요). `target.device` 는 시리얼만 받으며 원격 adb 서버 옵션(`-H/-P`)은 지원하지 않는다.
- iOS 는 `usbmuxd` + libimobiledevice 로 동작하나 페어링·개발자 디스크 이미지 마운트에 의존한다 (3.2절).
- 바인드 주소는 기본 `127.0.0.1` 을 유지한다. WSL2 의 localhost 포워딩으로 Windows 브라우저가 같은 출처(`Origin` == `Host`)로 접속한다.

Linux/macOS 엔진 + Windows 브라우저·조작 단말

```powershell
ssh -N -L 8765:127.0.0.1:8765 user@engine-host   # Windows 10 이상 내장 OpenSSH, 포워딩 후 http://127.0.0.1:8765 접속
xraygun status --server http://127.0.0.1:8765    # Windows 의 xraygun 은 HTTP/WS 클라이언트로만 동작 (adb 불필요)
```

- 서버에 `--host 0.0.0.0` 을 주는 대신 SSH 포트 포워딩을 쓴다 (13절). 포워딩된 `127.0.0.1:8765` 는 동일 출처라 `Origin` 검사를 통과한다.
- `xraygun tui / status / set / note / run / report / watch --server URL` 은 adb·libimobiledevice 없이 동작하므로 Windows 를 조작 단말,
  Linux/macOS 를 기기 연결 엔진으로 분리할 수 있다.

## 3. 기기 준비

### 3.1 Android

USB 디버깅

1. 설정 → 휴대전화 정보 → 빌드 번호 7회 탭 → 개발자 옵션 활성화 → USB 디버깅 켜기.
2. USB 연결 후 기기 화면의 "USB 디버깅 허용" 승인. `adb devices` 에서 상태가 `device` 여야 한다 (`unauthorized` 는 미승인,
   `offline` 은 재연결 필요). 엔진은 `engine.device_poll`(기본 5초)마다 `adb get-state` 로 연결 상태를 확인하고 미승인·2대 이상·
   미연결을 구분한 사유를 대시보드·TUI 헤더와 로그에 표시한다.
3. 기기가 2대 이상이면 `xraygun.yaml` 의 `target.device` 에 `adb devices` 시리얼을 지정한다 (미지정 시 `기기 2대 이상 연결 →
   target.device 에 adb 시리얼 지정 필요` 사유로 기기 상태가 `미연결` 이 되어 기기 플러그인이 보류된다). 숫자만으로 된 시리얼도 문자열로 변환되지만, `0` 으로 시작하는 값은 YAML 이 8진수로
   읽어 다른 값이 되므로(`0123456` → `42798`) 따옴표로 감싼다 (`device: "0123456"`).

Android 사용자 (업무 프로필 · Samsung Secure Folder)

- 모든 `adb.*` 플러그인과 `xraygun pull` 은 점검 대상 Android 사용자 id 를 `target.extra.user` 로 받는다 (0 주 사용자, 10 업무 프로필,
  150 Samsung Secure Folder 등 `pm list users` 의 id). 미지정이면 `pm list packages --user <u> <pkg>` 로 설치 사용자를 탐지해
  (0 → 나머지 사용자 순, 목록 조회 실패 시 0·10) 플러그인 상태에 캐시하고, 어느 사용자에도 없으면 0 으로 둔다.
- 사용자 id 는 데이터 디렉터리 `/data/user/<u>/<pkg>`(0 은 `/data/data/<pkg>`), `run-as --user <u>`, `pm path --user <u>`, 외부 저장소
  `/storage/emulated/<u>`, 사용자 CA `/data/misc/user/<u>/cacerts-added`, `ps -A` 의 USER 열(`u<u>_a...`) 필터에 일관되게 쓰이며 증적
  첫 줄에 `Android 사용자 <u>(출처)` 로 기록된다. 정수가 아니거나 음수면 플러그인은 `오류`, `pull` 은 `CliError` 로 종료한다.
- `xraygun doctor -p` 의 `기기 사용자` 행이 기기의 사용자 목록과 설정값을 대조하고, `xraygun pull --list` 는 설치된 서드파티
  패키지를 사용자별로 나열한다 (5.11절).

루팅 / 에뮬레이터 권장 사항

- 앱 데이터 디렉터리 점검(`adb.prefs_plaintext`, `adb.sqlite_scan`, `adb.file_permissions`)은 `run-as <pkg>`(debuggable 빌드) →
  adb root 셸 → `su -c`(Magisk/SuperSU) → `su 0 sh -c`(AOSP su) 순으로 접근을 시도한다. 릴리스 빌드를 비루팅 기기에서 점검하면
  접근이 불가해 `확인필요` 로 남으므로, 루팅 기기 또는 Google APIs(비 Play) 시스템 이미지 에뮬레이터(`adb root` 가능) 사용을 권장한다.
- Magisk 기기에서는 첫 `su` 호출 때 기기에 슈퍼유저 요청 대화상자가 뜬다. `Shell (com.android.shell)` 을 허용해야 하며, 40초 안에
  허용하지 않으면 해당 주기의 데이터 디렉터리 플러그인은 `접근 불가` 로 끝나고 다음 주기에 다시 시도한다. Zygisk DenyList 에
  대상 앱을 넣어 두면 앱이 루팅을 볼 수 없으므로 `adb.root_detection` 의 `루팅 탐지 미흡 추정` 은 점검 설정에 의한 과탐이다.
- 파일 본문 읽기(`adb exec-out`)는 adb 클라이언트가 첫 인자 이후를 각각 작은따옴표로 인용하는 규칙에 맞춰 인자를 원문으로 넘기고
  `su -c` 의 명령 문자열 안에서만 경로를 인용한다 (이중 인용 시 Magisk 기기에서 `sh: head -c N ...: inaccessible or not found` 가
  데이터로 돌아와 거짓 양호가 되던 결함 수정). `exec-out` 은 원격 종료 코드를 전달하지 않고 기기 stderr 가 stdout 에 합류하므로
  `Permission denied`·`No such file`·`run-as: package not debuggable` 같은 짧은 출력은 `읽기 실패` 로 기록한다 (전부 실패 → `오류`,
  일부 → `확인필요`).
- 루팅 탐지(`adb.root_detection`)·에뮬레이터 탐지(`adb.emulator_detection`)·계측 탐지(`adb.frida_detection`)는 각각 루팅 기기,
  에뮬레이터, frida-server 실행 상태에서 앱을 실행해야 판정이 나온다. 해당 환경이 아니면 `확인필요` 로 재점검을 안내한다.
- `adb.debuggable` 은 기기 빌드가 `userdebug/eng`(`ro.debuggable=1`)이면 모든 프로세스가 `adb jdwp` 에 노출되므로 앱 판정을
  `확인필요` 로 낮춘다. 디버그 가능 여부의 최종 판정은 `user` 빌드 기기에서 수행한다.
- 앱을 포그라운드에 띄운 상태여야 `adb.flag_secure`, `adb.screenshot`, `adb.webview_debug`(WebView 화면을 연 상태), 로그 모니터링
  (`adb.logcat_sensitive`)이 의미 있는 결과를 낸다.

플러그인 동작 세부 (실기기 형식 반영)

- `adb.sqlite_scan` 은 `<db>-wal` 파일의 프레임(체크포인트 전 최근 기록: 로그인 직후 토큰 등)을 본문과 합쳐 스캔한다
  (`include_wal`, 기본 true; 증적 `WAL N개 포함 스캔`). SQLite 헤더가 없는 파일은 양호가 아니라 `확인필요`(SQLCipher 여부·Realm/JSON
  등 형식 수동 확인)로 돌려준다. 여러 DB 와 WAL 을 순차로 읽으므로 체크리스트는 시간 상한 300초를 둔다.
- `adb.prefs_plaintext` 는 `shared_prefs`·`files` 를 재귀로 찾아(200 KB 미만, 최대 40개) Jetpack DataStore(`files/datastore/*.preferences_pb`)
  의 protobuf 를 키·값으로 해석해 함께 스캔한다.
- `adb.clipboard` 는 Android 12 이상에서 `dumpsys clipboard` 가 내용을 길이로 치환한 출력(`{T:12}`)을 감지해 `확인필요`(Frida 로
  `ClipboardManager.setPrimaryClip` 후킹 또는 기기에서 직접 확인)로 돌려주고, HTML·URI·Intent 항목만 있으면 `확인필요` 로 둔다.
- `adb.flag_secure` 는 포커스 창(`mCurrentFocus`)과 `ty=BASE_APPLICATION` 창만 판정하고 Splash Screen·Dialog·SurfaceView 자식 창은
  `정보(판정 제외)` 로만 기록한다 (SECURE 창이 하나라도 있으면 캡처가 차단되므로). 모든 창을 개별 판정하려면 체크리스트 params
  `strict_windows: true`.
- `adb.proxy_settings` 는 `settings global` 의 전역 프록시와 함께 Wi-Fi 설정 화면의 네트워크별 프록시(`dumpsys connectivity` 의
  LinkProperties HttpProxy, `dumpsys wifi` 의 HTTP proxy/PAC)를 조회해 둘 다 없을 때만 `미설정(전역·네트워크별 모두 없음)` 으로
  요약한다. 사용자 CA 디렉터리는 shell 권한으로 읽을 수 없으므로 adb root 또는 su 기기에서만 목록화하고 비루팅은 `비루팅: 확인 불가`.
- `adb.webview_debug`(신규, RESILIENCE-16, 60초 주기)는 `/proc/net/unix` 에서 앱 pid 의 `@webview_devtools_remote_<pid>` 소켓을 찾아
  노출 시 `취약` 으로 판정하고, `adb forward tcp:<빈 포트> localabstract:<소켓>` 으로 DevTools `/json` 의 페이지 URL·제목을 증적에 남긴
  뒤 forward 를 해제한다. 다른 프로세스의 소켓(`@chrome_devtools_remote` 등)은 정보로만 기록한다.
- `manifest.permissions` 의 위험 권한 목록은 Android 14 기준 런타임 dangerous 권한(`READ_MEDIA_*`, `NEARBY_WIFI_DEVICES`,
  `BLUETOOTH_ADVERTISE`, `BODY_SENSORS_BACKGROUND`, `ACTIVITY_RECOGNITION`, `UWB_RANGING`, `POST_NOTIFICATIONS` 등)과 특수 권한
  (`MANAGE_EXTERNAL_STORAGE`, `SYSTEM_ALERT_WINDOW`, `QUERY_ALL_PACKAGES` 등)을 포함하며 체크리스트 params `extra_dangerous` 로 추가한다.
- Play Feature Delivery 의 동적 기능 모듈(feature split)은 `xraygun pull --decompile` 이 base.apk 와 함께 디컴파일하고, 그 매니페스트를
  `target.extra.manifests` 로 지정하면 `manifest.*` 플러그인이 base 와 병합해 점검한다 (4.3절).

frida-server 설치·실행 (후킹 서비스, 루팅 기기)

```bash
pip show frida | grep Version                                    # 호스트 frida 버전 (예: 17.26.2)
# github.com/frida/frida/releases 에서 같은 버전의 frida-server-<버전>-android-<abi>.xz 내려받기 (abi: arm64, arm, x86_64, x86)
unxz frida-server-17.26.2-android-arm64.xz
adb push frida-server-17.26.2-android-arm64 /data/local/tmp/frida-server
adb shell "chmod 755 /data/local/tmp/frida-server"
adb shell "su -c '/data/local/tmp/frida-server -D'"              # root 로 데몬 실행 (기본 tcp:27042, adb 서버 경유 접속)
xraygun doctor -p xraygun.yaml                                   # frida · 브리지 번들 · frida-server (기기) 행이 정상·일치인지 확인
```

- frida-core 는 adb 서버를 통해 기기의 frida-server 에 접속하므로 수동 `adb forward` 가 필요 없다. 버전이 다르면 `frida-server 프로토콜 불일치`
  (메이저) 또는 `frida-server 버전 차이 … → 동일 버전 권고`(마이너·패치, `hooks.version_policy: warn` 기본) 로 표시된다.
- `hooks.enabled: true` 면 엔진 시작·기기 재연결 시 자동 부착(`hooks.autostart`)하며 앱이 아직 실행 중이 아니면 `앱 대기` 상태로 3초마다 재확인한다
  (`hooks.wait_for_app`). Magisk Zygisk DenyList·Shamiko 등이 켜진 상태에서는 앱이 frida-server 를 보지 못할 수 있으므로 점검 설정과 판정을 분리해 기록한다.
- 원격 frida-server(`frida-server -l 0.0.0.0:27042`)는 `hooks.remote: host:port` 로 지정한다 (adb 없이 동작).

프록시 전송과 CA 신뢰 (xraygun proxy / xraygun ca)

```bash
xraygun proxy set --usb 8080 -p xraygun.yaml     # adb reverse tcp:8080 tcp:8080 + settings put global http_proxy 127.0.0.1:8080 → 재확인 → 도달성 프로브
xraygun proxy set 192.168.0.10:8080 -p xraygun.yaml  # Wi-Fi 전송: 호스트 LAN 주소 (리스너를 그 주소에 바인드, 클라이언트 격리 확인)
xraygun proxy status -p xraygun.yaml               # 전역 프록시·adb reverse·네트워크별 프록시·프로브 결과·기기 시각 차이
xraygun proxy probe -p xraygun.yaml                # 기기 셸에서 nc -w 3 HTTP/1.0 프로브 (연결 거부·시간 초과·mitmproxy 502 구분)
xraygun proxy clear -p xraygun.yaml                # http_proxy=:0 → 키 삭제 → 도구가 등록한 adb reverse 제거 (proxy set 의 Ctrl-C 도 자동 해제)
xraygun proxy restore -p xraygun.yaml              # evidence_dir/flows/device_state.json 기준으로 이전 http_proxy 값·reverse 포트 복구
xraygun ca hash ~/.mitmproxy/mitmproxy-ca-cert.pem  # subject_hash_old·SHA-256·주체·유효기간·CA:TRUE (PEM/DER, 외부 암호 라이브러리 불필요)
xraygun ca check -p xraygun.yaml                   # 시스템 저장소(APEX 또는 /system)·사용자 저장소·zygote 네임스페이스에서 설치 상태 → ca_trust 판정
xraygun ca push -p xraygun.yaml                    # <hash>.0 을 /data/local/tmp/ 에, <tool>-ca.cer 를 /sdcard/Download/ 에 push
xraygun ca install --dry-run -p xraygun.yaml       # tmpfs 주입 스크립트·전제 조건·롤백·영속성 경고 출력 + 확인 토큰 발급 (10분)
xraygun ca install --confirm TOKEN -p xraygun.yaml  # 토큰 확인 후 실행 → zygote 네임스페이스 검증 → 증적 기록 → 활성 세션 ca_trust=system
xraygun ca uninstall -p xraygun.yaml               # umount -l (셸·zygote·앱 네임스페이스) 반복, 잔존 시 재부팅 안내
```

- 전송 경로(`traffic.transport`): `usb`(기본, `adb reverse` + 기기 프록시 `127.0.0.1:8080`, 리스너는 루프백 바인드로 충분), `wifi`(호스트 LAN 주소,
  `traffic.proxy_listen` 을 LAN 주소로 지정하거나 `xraygun proxy addon-path --listen-host`), `wireguard`(mitmproxy WireGuard 모드, Flutter·자체 소켓·QUIC 등
  프록시 비인식 트래픽; WireGuard 앱의 Included Applications 에 대상 앱만 넣고 `traffic.wireguard_apps` 에 같은 패키지를 적으면 터널 플로우 귀속 확정), `manual`. `settings put global http_proxy` 는 즉시 적용되며(ContentObserver) Wi-Fi 설정 화면의 네트워크별 프록시와 별개다.
- 사용자 저장소 설치: `ca push` 뒤 설정 → 보안 → 암호화 및 사용자 인증 정보 → 인증서 설치 → CA 인증서에서 `Download/<tool>-ca.cer` 를 고른다. targetSdk 24 이상
  앱은 사용자 CA 를 기본적으로 신뢰하지 않으므로(NSC `user` 앵커 또는 debuggable 빌드에서만) 이 단계의 복호화 여부는 NETWORK-05 의 근거가 된다.
- 시스템 저장소 주입(Android 14 이상은 Conscrypt APEX `/apex/com.android.conscrypt/cacerts`, 13 이하는 `/system/etc/security/cacerts`): 디스크의 `/system` 을
  수정하지 않고 기존 루트 인증서를 복사한 tmpfs 를 저장소 위에 마운트한 뒤 `<hash>.0` 을 추가하고, zygote 와 실행 중 앱의 마운트 네임스페이스에 같은 bind 를 넣는다
  (HTTP Toolkit 방식). 재부팅 시 소멸하며(`시스템 CA 주입(tmpfs)은 재부팅 시 소멸 → 재부팅 후 재실행 필요`) 영구 설치는 Magisk/KernelSU 모듈(수동 단계)로 한다.
  `--dry-run` 은 기기에 아무것도 쓰지 않고 스크립트 전문·전제 조건(루트 셸, SDK, zygote pid, nsenter/mount/umount/chcon/pidof)·롤백 명령·대상 앱 pid 를
  출력하며 조건이 충족될 때만 같은 CA 파일에 묶인 확인 토큰(8자, 10분, 1회용)을 발급한다. `--confirm TOKEN` 은 토큰·CA 지문·만료를 확인한 뒤에만 실행하고
  출력을 `evidence_dir/flows/ca_install_<ts>.log` 에 남긴다. 도구는 `remount`, `avbctl`, Magisk 모듈 설치, `iptables` 를 생성·실행하지 않는다
  (`/system 파티션 직접 수정은 부트루프 위험으로 미지원 → tmpfs 방식 또는 Magisk/KernelSU 모듈 사용`).
- 위험: 빈 tmpfs 가 남으면 기기 전체 TLS 가 실패하므로 주입 스크립트는 `set -e` 와 EXIT 트랩으로 중간 실패 시 tmpfs 를 해제한다. OEM 빌드의 SELinux·`su` 구현에
  따라 실패할 수 있으며 그때는 `xraygun ca uninstall` 또는 재부팅으로 원복한다. 점검이 끝나면 `proxy clear`·`ca uninstall` 로 기기 설정을 되돌린다.
- 기존 수동 명령(`adb shell settings put global http_proxy 192.168.0.10:8080`, 해제 `:0`)도 그대로 유효하며 Wi-Fi 설정 화면의 "프록시 수동" 은
  `adb.proxy_settings` 가 네트워크별 프록시로 기록한다. 릴리스 빌드의 NSC 가 `certificates src="user"` 를 신뢰하면 그 설정 자체가 `취약` 으로 판정된다
  (`manifest.nsc`). `adb.proxy_settings` 는 프록시·사용자 CA 상태를 정보성(`확인필요`)으로 기록해 점검 환경을 리포트에 남긴다.
- 피닝 사다리: `ca_trust` 단계(none → user → system)마다 캡처 세션을 하나씩 돌린다 (`xraygun flows session start --ca-trust auto|none|user|system`; `auto` 는
  `ca check` 결과). NETWORK-04 는 `none` 세션, NETWORK-05 는 `user` 세션, NETWORK-06 은 `system` 세션을 각각 읽으므로 다음 단계로 넘어가도 이전 판정이
  유지된다 (6절).

### 3.2 iOS

연결과 신뢰 설정

1. USB 연결 후 기기에서 "이 컴퓨터를 신뢰" 승인 (필요 시 `idevicepair pair`).
2. `idevice_id -l` 로 UDID 확인. 기기가 2대 이상이면 `target.device` 에 UDID 를 지정한다. 미지정 상태로 2대 이상 연결되면
   `기기 2대 이상 연결 → target.device 에 UDID 지정 필요` 사유로 기기 상태가 `미연결` 이 되어 iOS 기기 플러그인이 보류된다 (Android 와
   같은 차단; `engine.device_poll: 0` 이면 감시 없이 플러그인이 `오류` 를 돌려준다).
3. `ideviceinstaller -l`(1.1.x) 또는 `ideviceinstaller list --user`(1.2.0 이상)로 대상 앱(번들 ID)이 설치되어 있는지 확인한다. 도구는
   첫 호출 시 `--help` 출력으로 두 구문을 판별해 캐시하고, 설치 앱 목록은 120초 동안 캐시해 30초 주기 플러그인이 매번 전체 목록을
   재조회하지 않는다. 로그 필터용 프로세스명은 번들(`app_dir`/`ipa`)의 `CFBundleExecutable` → `target.extra.process` → 기기 설치
   앱 목록 → 번들 ID 마지막 요소(추정) 순으로 결정된다.
4. `ios.screenshot` 은 `idevicescreenshot`(screenshotr 서비스) 을 사용하며 iOS 16 이하에서 개발자 디스크 이미지 마운트
   (`ideviceimagemounter`)가 필요하다. iOS 17 이상은 screenshotr 가 lockdownd 서비스로 노출되지 않아(personalized DDI + RSD 터널 필요)
   플러그인이 `ProductVersion` 을 확인해 `확인필요` 를 1회 기록하고 항목을 초기화하기 전까지 재시도를 중단한다. 대체 수단:
   `sudo pymobiledevice3 remote tunneld` 실행 상태에서 `pymobiledevice3 developer dvt screenshot <파일>.png`(필요 시
   `pymobiledevice3 mounter auto-mount`) 또는 기기에서 직접 캡처해 `evidence_dir/screenshots/` 에 두고 비고에 경로를 기재한다.
5. 로그(`idevicesyslog`)는 로깅 프로파일이 없으면 os_log 의 동적 인자가 `<private>` 로 치환된다. `ios.syslog_sensitive` 는 값 부분이
   마스킹 토큰(`<private>`, `<mask.hash: '...'>`)뿐인 일치를 노출로 세지 않고 `비공개(<private>) 마스킹 N건` 으로 따로 기록하며,
   실제 값 일치가 없고 마스킹만 있으면 `확인필요`(로깅 프로파일 설치 후 재점검)로 둔다. Apple 의 로깅 프로파일을 설치하면 값이 보인다.

도구 버전별 차이 (래퍼가 흡수)

- `idevicesyslog` 상태 줄은 master 의 `[connected:UDID]` 와 1.3.0 의 `[connected]`(UDID 없음) 두 형식 모두 스캔 라인에서 제거한다
  (이전에는 1.3.0 형식이 로그 줄로 집계되어 앱이 로그를 내지 않아도 양호가 나오던 결함). 로그 줄 형식은 1.3.0 이후 기기명이 없고
  master 는 시각에 마이크로초가 붙는다. `-p` 필터는 1.2.x 이전에 미지원(전체 로그를 받아 로컬 필터)이고 1.3.0 이후는 접두 일치
  (`-p Foo` 가 `FooBank` 줄도 통과)이므로 프로세스명 정확 일치로 후처리한다.
- `ideviceinstaller` 1.2.0 의 `list --all --xml` 과 1.1.x 의 `-l -o list_all -o xml` 을 자동 선택하고, XML 실패 시 텍스트 출력을 머리글
  행의 열 이름으로 해석한다 (머리글 없는 1.1.1 의 2열은 CFBundleVersion).
- `idevicescreenshot`·`ideviceinfo` 는 오류 문구를 stdout 으로 내고 비정상 종료하므로 종료 코드 기준으로 실패를 판정하고
  stdout·stderr 를 오류 문구에 포함한다. 스크린샷은 `Screenshot saved` 메시지 또는 파일 존재를 확인한다.

탈옥 여부에 따른 가능 범위

| 구분 | 비탈옥 기기 | 탈옥 기기 |
|---|---|---|
| 기기 정보·설치 앱 목록 | 가능 (`ios.device_info`, 점검 환경으로 기록) | 가능 |
| 시스템 로그 민감정보 모니터링 | 가능 (`ios.syslog_sensitive`, `<private>` 마스킹은 로깅 프로파일 필요) | 가능 |
| 스크린샷 증적 | iOS 16 이하 가능 (개발자 디스크 이미지 필요), iOS 17 이상은 `확인필요` + pymobiledevice3/수동 캡처 | 동일 |
| 탈옥 탐지 동작 확인 | 불가 → `확인필요` (탈옥 기기에서 재점검 안내) | 가능 (`ios.jailbreak_detection`) |
| 앱 샌드박스 파일·Keychain·백그라운드 스냅샷 열람 | 불가 → `howto` 절차로 수동 판정 | objection / Frida / ssh 로 `howto` 절차 수행 |
| 프록시 CA 전체 신뢰 확인 | 설정 화면 확인 후 `xraygun flows session update --ca-trust system\|none` 수동 기록 | `xraygun ca check --ssh`(또는 백업·덤프 사본 `--db`)로 신뢰 저장소(`TrustStore.sqlite3`) 판정 후 기록 (5.16절, 실기기 미검증) |
| 정적 분석 (Info.plist, entitlements, Privacy Manifest, Mach-O, 문자열, 앱 확장) | 가능 (복호화된 IPA 또는 `.app` 필요) | 가능 |

- `ios.jailbreak_detection` 은 번들 ID 사전(Cydia·Sileo·Zebra·Dopamine·unc0ver·Odyssey·Taurine·Chimera·Electra·palera1n·Filza·NewTerm)
  과 고유 토큰으로 탈옥 스토어·도구를 찾는다. 일반 명사와 겹치는 표시명(Zebra·Odyssey·Chimera·Electra)은 번들 ID 일치만 인정하고
  `jailbreak` 토큰은 쓰지 않으며(탈옥 탐지 라이브러리·점검 앱 오탐 방지), TrollStore 는 `사이드로드 도구(비탈옥)` 로 표기하고 탈옥
  판정에서 제외한다. 설치 앱 전체를 조회하므로 체크리스트는 시간 상한 180초를 둔다.
- 정적 플러그인은 앱 확장(`PlugIns/*.appex`)의 Info.plist·entitlements·Privacy Manifest·실행파일·내부 Frameworks 를 함께 평가해
  라벨(`PlugIns/Share.appex: ...`)과 함께 증적에 병기하고 최악 상태로 집계한다.
- `ios.plist_ats` 는 `NSAllowsArbitraryLoadsInWebContent`/`ForMedia`/`NSAllowsLocalNetworking` 중 하나라도 있고 MinimumOSVersion 이
  10 이상(또는 미지정)이면 `NSAllowsArbitraryLoads` 가 iOS 10 이상에서 무시된다는 규칙을 반영해 정보 줄로 강등하고 세부 키만 판정한다.
- `ios.binary_protections` 는 Swift 전용 바이너리(`_swift_release` 참조, `_objc_release` 없음)의 스택 카나리 심볼 부재를 언어 특성으로
  보아 `확인필요` 로 두고(C/ObjC 혼재 여부 확인), 혼합 바이너리는 `취약` 을 유지한다.
- `ios.privacy_manifest` 는 `PrivacyInfo.xcprivacy` 가 없을 때 실행파일의 Required Reason API 심볼군(파일 타임스탬프·부팅 시각·디스크
  공간·활성 키보드·UserDefaults) 사용 흔적이 있으면 `취약`, 없으면 `확인필요` 로 분기하고, 있을 때는 사유 코드를 승인 목록과 대조한다.

IPA 확보 방법

- 개발팀 제공: Xcode Archive → Export (Development / Ad Hoc / Enterprise). 서명 유형은 `ios.bundle_inventory` 가 프로비저닝 프로파일에서
  식별해 기록한다.
- App Store 배포본은 FairPlay 로 암호화되어 있어 `ios.binary_strings` 가 `cryptid=1` 을 감지하면 `확인필요`(복호화 IPA 로 재점검)로
  보고한다. 탈옥 기기에서 frida-ios-dump 등으로 복호화 덤프(MASTG-TECH-0054)를 만들어 `ipa` 에 지정한다.
- IPA 대신 압축을 푼 `Payload/<App>.app` 디렉터리를 `app_dir` 로 직접 지정할 수 있다. IPA 는 `evidence_dir/ipa/<이름>/` 에 1회 추출되어
  재사용되며, 이 디렉터리는 대시보드의 `/evidence/` 경로로도 제공된다 (13절).

Frida 와 프록시 (탈옥 기기)

- 후킹: 탈옥 iOS 15–17(rootless Dopamine/palera1n 또는 rootful)에 build.frida.re 저장소를 추가하고 Frida 패키지(호스트 `frida` 와 같은 버전)를 설치한다.
  frida-core 는 usbmuxd 로 접속하므로 macOS/Linux/Windows 어디서나 `idevice_id` 없이 부착할 수 있다 (`target.device` 는 UDID). 로그 필터·부착 대상 프로세스명은
  `target.extra.process` 로 지정한다 (fnmatch 또는 pid).
- 프록시·CA: iOS 는 CLI 설정 수단이 없어 `xraygun proxy guide --ios` 가 절차를 출력한다 — 설정 > Wi-Fi > (i) > 프록시 구성 > 수동(서버·포트, 네트워크별 설정,
  셀룰러 미적용) → Safari 로 CA 내려받기(mitmproxy `http://mitm.it`, Burp `http://burpsuite`, Caido `http://<호스트>:8080/ca.crt`) → 설정 > 일반 > VPN 및 기기 관리 > 설치
  → 설정 > 일반 > 정보 > 인증서 신뢰 설정 → 루트 인증서 전체 신뢰.
  탈옥 기기는 `xraygun ca check --ssh root@<기기 IP>` 가 SSH 로 받은 신뢰 저장소(`TrustStore.sqlite3`) 사본에서 프록시 CA 의 등록·전체 신뢰를
  판정하고 운영자가 확인하면(또는 `--yes`) 활성 캡처 세션에 `ca_trust` 를 기록한다(5.16절). 백업·파일 시스템 덤프에서 꺼낸 사본은
  `xraygun ca check --db <파일>` 로 같은 판정을 한다. 두 경로 모두 쓸 수 없으면 전체 신뢰 스위치를 화면에서 확인해
  캡처 세션에 `--ca-trust system|none` 을 직접 기록한다 (`xraygun flows session update --ca-trust system`; `--ca-trust auto` 는 iOS 에서 거부). USB 전송 대안: `iproxy 2222 22` 후
  `ssh -R 8080:localhost:8080 mobile@localhost -p 2222` 로 기기의 `127.0.0.1:8080` 을 호스트 프록시로 연결. `GlobalHTTPProxy` 프로파일은 감독 기기 전용.
- SSL Kill Switch 등 기기 전역 신뢰 변경을 켠 상태로 캡처하면 `xraygun flows session start --tweak ssl-kill-switch` 로 세션에 기록한다. 그 세션의 복호화 플로우는
  피닝 부재 근거(`flow.pinning` 의 복호화 열)에서 제외되고 `flow.sensitive`/`flow.session` 분석에만 쓰인다. `proxy set/clear/probe/restore`·`ca push/install/uninstall`
  은 iOS 프로젝트에서 `iOS 는 CLI 설정 미지원 → xraygun proxy guide --ios 로 수동 절차 확인` 으로 거부되고, `ca check` 는 같은 안내와
  `탈옥 기기 SSH 확인: xraygun ca check --ssh root@<기기 IP> [--ssh-key <개인 키>] → … (백업·파일 시스템 덤프에서 꺼낸 사본은 --db <파일>)` 줄을 출력한다
  (`--ssh`·`--db` 지정 시 신뢰 저장소 판정).

## 4. 프로젝트 설정 파일 (xraygun.yaml)

### 4.1 생성

```bash
xraygun init                       # ./xraygun.yaml 템플릿 생성 (이미 있으면 오류)
xraygun init -o bank-app.yaml --name "모바일 뱅킹 앱 진단"
```

생성된 템플릿의 주석을 따라 `target` 을 채운다. `init` 은 설정 파일 옆에 `hooks/` 디렉터리(`README.md` 작성 안내, `example_observe.js.disabled` 예제)도
만들며 기존 파일은 덮어쓰지 않는다 (`xraygun hooks init` 으로 따로 생성 가능). 대부분의 명령은 `-p FILE` 로 설정 파일을 받으며, 생략하면 현재 디렉터리의
`xraygun.yaml` 을 사용한다. `--demo [android|ios]` 는 설정 파일 없이 내장 시뮬레이션 프로젝트를 사용한다.

### 4.2 키 설명

| 키 | 기본값 | 설명 |
|---|---|---|
| `name` | `앱 취약점 진단` | 프로젝트 이름 (헤더·리포트 제목) |
| `checklist` | `mobile_masvs_ko` | 내장 체크리스트 이름(`xraygun checklists`) 또는 YAML 파일 경로. 상대 경로는 설정 파일 디렉터리 기준 |
| `state_file` | `.xraygun/state.json` | 판정·비고·증적·이력과 플러그인 누적 상태(`plugin_state`: logcat 커서, 누적 탐지 수, 집계 시작 시각, 스크린샷 보관 목록 등 JSON 직렬화 가능 값)와 아티팩트 해시를 저장. 재시작 시 복원되며 `null` 이면 저장하지 않음. 해석 불가 파일은 `.bak` 으로 보존 후 초기 상태로 시작 |
| `run_on_start` | `true` | 서버 시작 시 자동 점검 1회 실행 (`--no-run-on-start` 로 생략). 첫 기기 상태 확인을 최대 15초 기다린 뒤 실행 |
| `server.host` | `127.0.0.1` | 대시보드/API 바인드 주소. `0.0.0.0`·`::` 은 인증 없는 API 를 네트워크에 노출 (경고 출력). IPv6 는 `::1`·`"[::1]"` 모두 허용(바인드는 대괄호 없이, 접속 주소·표식·애드온 `xraygun_url` 은 `http://[::1]:8765`), 빈 값·`null` 은 기본값 |
| `server.port` | `8765` | 포트 |
| `engine.max_parallel` | `4` | 동시에 실행하는 플러그인 스레드 수 (1–64). 초과 항목은 실행 슬롯을 기다리며 `대기`(`queued`)로 표시 |
| `engine.device_poll` | `5` | 기기 연결 상태 확인 주기(초, 0–86400). `0` 이면 감시 비활성(항상 연결로 간주). 연결 해제 중에는 기기 플러그인(`adb.*`, iOS 동적) 실행을 보류 |
| `engine.watch_inputs` | `true` | `target` 의 manifest/apk/ipa(파일)·source_dir/app_dir(디렉터리) 변경을 감시해 3초 디바운스 후 정적 점검 재실행 (`watchfiles` 또는 15초 mtime 폴링) |
| `target.platform` | `android` | `android` 또는 `ios`. 앞뒤 공백 제거·소문자화 후 판정하므로 `Android` 도 허용되며, 그 외 값은 `target.platform 은 android 또는 ios 중 하나 (현재 값: ...)` 오류로 종료. 다른 플랫폼 전용 항목은 `해당없음` 처리 |
| `target.package` | - | Android 패키지명 / iOS 번들 ID. 기기 점검(프로세스 탐색, run-as, pm path)과 번들 ID 대조에 사용. 값이 adb shell·run-as 인자와 파일 경로에 그대로 쓰이므로 비어 있지 않으면 형식을 검증한다 — Android: 영문으로 시작하는 식별자 구간 2개 이상을 점으로 연결(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`), iOS: 영문/숫자로 시작하고 영문/숫자/마침표/하이픈으로 된 번들 ID(`^[A-Za-z0-9][A-Za-z0-9.-]*$`) 또는 Android 형식. 공백·따옴표·셸 메타문자가 있으면 `프로젝트 설정 파일 해석 실패: target.package 형식 오류: 'com example' → 영문/숫자/밑줄/마침표로 된 패키지명(점으로 구분된 2개 이상 구간, 영문 시작)만 허용`(iOS 는 `... → 영문/숫자/마침표/하이픈으로 된 번들 ID(또는 Android 패키지명 형식)만 허용`) 오류로 종료. 미설정이면 `xraygun pull --list` 로 설치 패키지를 확인해 기재 |
| `target.device` | 비움 | Android: adb 시리얼, iOS: UDID. 비우면 연결된 첫 기기(2대 이상이면 오류). `demo` 는 시뮬레이션 백엔드. 숫자만으로 된 값은 문자열로 변환 (`0` 으로 시작하면 따옴표 필요, 3.1절) |
| `target.api_hosts` | `[]` | `net.tls_scan` 대상. `host`, `host:port`, `https://host:port/path` 형식 (기본 포트 443). 단일 문자열도 목록으로 수용 |
| `target.apk` | - | APK 경로. androguard 가 있으면 매니페스트 직접 분석, `secrets.scan`·`sca.osv` 는 androguard 없이도 APK 내부(resources.arsc, META-INF)를 스캔. 아티팩트(sha256·크기·버전) 계산 대상 |
| `target.manifest` | - | apktool 로 디코딩한 `AndroidManifest.xml` 경로. `apk` 보다 우선. 같은 디렉터리의 `apktool.yml` 에서 targetSdk 를 보완하고 `res/xml` 규칙 파일(NSC, 백업 규칙, FileProvider 경로)을 찾음. versionName/versionCode 는 아티팩트 버전으로 기록 |
| `target.source_dir` | - | jadx(`sources/`) 또는 apktool 출력 디렉터리, 혹은 소스 트리. `source.grep`, `source.obfuscation`, `source.sdk_inventory`, `secrets.scan`, `sca.osv` 입력. `pull --decompile` 은 base 와 feature split 출력을 함께 담은 `<out>/decompiled` 를 권장값으로 안내 |
| `target.ipa` | - | IPA 경로. `evidence_dir/ipa/<이름>/` 에 1회 추출 후 mtime·크기로 캐시. Info.plist 의 CFBundleShortVersionString/CFBundleVersion 을 아티팩트 버전으로 기록 |
| `target.app_dir` | - | 추출된 `.app` 번들(또는 `Payload/` 상위) 디렉터리. `ipa` 보다 우선 |
| `target.evidence_dir` | `state_file` 디렉터리의 `evidence/` | 스크린샷(`screenshots/`), IPA 추출(`ipa/`), `xraygun pull` 의 `artifact.json`, 후킹 증적(`hooks/`), 트래픽 증적(`flows/`) 저장 위치 (아래 증적 디렉터리 구성). `state_file` 이 `null` 이면 프로젝트 기준 `.xraygun/evidence`. 이 디렉터리의 파일은 대시보드가 `GET /evidence/<상대 경로>` 로 제공하므로 다른 파일과 섞지 않는다 (13절) |
| `target.extra.user` | 미지정(자동 탐지) | Android 사용자 id (0 주 사용자, 10 업무 프로필, 150 Samsung Secure Folder 등). 3.1절 |
| `target.extra.manifests` | - | feature split 의 디코딩된 `AndroidManifest.xml` 경로 목록(문자열 하나 허용). 프로젝트 기준 상대 경로는 manifest/source_dir/apk 의 상위 디렉터리에서 해석하며 `manifest.*` 플러그인이 base 와 병합(컴포넌트는 종류·이름 기준 base 우선, 권한은 합집합). 경로가 없으면 `오류` |
| `target.extra.res_dir` | - | Android `res/xml` 탐색 추가 디렉터리 (매니페스트·source_dir 와 다른 위치에 리소스가 있을 때) |
| `target.extra.entitlements` | - | iOS entitlements plist 경로 (또는 매핑). 지정하지 않으면 실행파일 코드서명 블록 → `embedded.mobileprovision` 순으로 추출 |
| `target.extra.process` | - | iOS 로그 필터용 프로세스명 (번들에서 `CFBundleExecutable` 을 읽지 못할 때). 후킹 서비스는 양 플랫폼에서 부착 대상 선택에도 쓴다: 프로세스명(fnmatch, 중복 일치 시 오류) 또는 pid 정수(따옴표로 적은 숫자 `"12345"` 도 pid 로 해석, `target.extra.process 는 프로세스명 또는 pid 정수`) |
| `target.extra.sca_files` | - | `sca.osv` 가 추가로 읽을 의존성 파일 목록 (`gradle.lockfile`, `Podfile.lock`, `Package.resolved` 등) |

`hooks:` — Frida 후킹 서비스 (`HooksConfig`; 알 수 없는 키·범위 밖 값은 `hooks 에 알 수 없는 키: …` / `hooks.<키> 은 … (현재 값: …)` 오류로 종료)

| 키 | 기본값 | 범위 | 설명 |
|---|---|---|---|
| `hooks.enabled` | `false` | bool | 후킹 서비스 생성. false 면 `hook.*` 플러그인은 `skip`, `/api/hooks*` 는 404 |
| `hooks.scripts_dir` | `hooks` | 경로 | 저장 후킹 스크립트(`*.js`, 한 단계 하위 디렉터리 포함) 디렉터리. 없으면 시작 경고 `후킹 스크립트 디렉터리 없음: … → xraygun hooks init 으로 생성` |
| `hooks.mode` | `attach` | `attach` \| `spawn` | 실행 중 프로세스 부착 또는 앱 재기동 후 초기화 구간(`Application.onCreate`, 앱 델리게이트)부터 관측 |
| `hooks.autostart` | `true` | bool | 엔진 시작·기기 재연결 시 자동 부착. false 면 `xraygun hooks attach` 또는 대시보드 `부착` |
| `hooks.autobind` | `true` | bool | 프로젝트 스크립트 머리말 `items` 의 항목에 `hook.observe` 행 자동 연결 |
| `hooks.builtin` | `auto` | `auto` \| `all` \| `none` \| 이름 목록 | 내장 스크립트 선택. `auto` 는 체크리스트 `hook.*` 스펙이 참조하는 것만 (`hooks.builtin 에 알 수 없는 내장 스크립트: … → xraygun hooks list --builtin`) |
| `hooks.disabled` | `[]` | 이름 목록 | 내장·프로젝트를 가리지 않고 절대 적용하지 않는 스크립트 |
| `hooks.bridges` | `lazy` | `lazy` \| `prepend` \| `none` | Java/ObjC/Swift 브리지 주입 방식 (docs/HOOKS.md 10절) |
| `hooks.bridges_dir` | 비움 | 경로 | `java.js`/`objc.js`/`swift.js` 를 담은 디렉터리로 내장 번들 대체 (`hooks.bridges_dir 에 java.js/objc.js/swift.js 없음: …`) |
| `hooks.runtime` | `default` | `default` \| `qjs` \| `v8` | GumJS 런타임 (`v8` 은 기기 frida-server 빌드가 지원할 때만) |
| `hooks.remote` | 비움 | `host:port` (IPv6 는 `[::1]:27042`) | USB 대신 TCP frida-server. `hooks.remote 는 host:port 형식` |
| `hooks.remote_token` | 비움 | 문자열 | `add_remote_device(token=)`. `doctor --json` 에서는 `설정됨 (N자)` 로만 표시 |
| `hooks.device_timeout` | `10` | 1–120 | 기기 탐색 대기(초) |
| `hooks.attach_timeout` | `20` | 5–300 | 프로세스 탐색 + attach/spawn 예산(초) |
| `hooks.script_timeout` | `30` | 5–300 | 스크립트 1개 create+load+init 예산(초). 머리말 `timeout` 으로 개별 지정 |
| `hooks.resume_grace` | `10` | 0–60 | spawn 모드: 스크립트 적용이 끝나지 않아도 이 시간 뒤 앱 재개 |
| `hooks.reconnect` | `true` | bool | attach 모드: `process-terminated`/`connection-terminated`/`device-lost` 뒤 재부착 |
| `hooks.reconnect_delay` | `5` | 1–300 | 첫 백오프(초, 2배 증가, 상한 60) |
| `hooks.reconnect_max` | `10` | 0–100 | 연속 재부착 시도 상한 (0 이면 비활성). `앱 대기` 는 시도에 포함되지 않음 |
| `hooks.max_events` | `5000` | 100–100000 | 스크립트별 링 버퍼 |
| `hooks.max_file_bytes` | `5242880` | 1024–104857600 | `file` 종류 메시지 크기 상한 |
| `hooks.version_policy` | `warn` | `strict` \| `warn` \| `ignore` | 호스트 frida 와 기기 frida-server 버전 비교: `strict` 불일치 시 오류, `warn` 경고 + `version_match: false`, `ignore` 로그만 |
| `hooks.params` | `{}` | `{스크립트 이름: {키: 값}}` | 스크립트별 파라미터 덮어쓰기 (머리말 `params` < `hooks.params` < 스펙 `args`). 내장 체크리스트 스펙은 `args` 를 지정하지 않으므로 이 값이 그대로 적용되고, 사용자 체크리스트 스펙의 `args` 는 같은 키의 이 값을 덮어씀. 예: `hooks.params.sdk_data_android.pii_markers`. `doctor --json` 에서는 `pii_markers` 를 `<marker:k>`, 이름이 민감한 키(`password`·`api_key`·`auth_token` 등)의 값을 `설정됨 (N자)` 로 표시. YAML 날짜 값은 ISO 8601 문자열로 전달 |
| `hooks.spawn_aux` | `{}` | 키 ⊆ `activity, receiver, action, uid` | Android spawn 옵션 |
| `hooks.wait_for_app` | `true` | bool | attach 모드에서 앱 미실행 시 `앱 대기` 상태로 3초마다 무제한 재확인. false 면 `attach_timeout` 뒤 백오프 |
| `hooks.load_budget` | `120` | 30–900 | 초기 순차 스크립트 적용 총 예산(초). 초과분은 `부착됨` 상태에서 백그라운드로 계속 |
| `hooks.restore_hours` | `24` | 0–720 | 서비스 시작 시 같은 패키지·기기의 최근 세션(`hooks/<세션>/*.jsonl`)을 이 시간 안이면 버퍼에 복원 (0 이면 비활성) |
| `hooks.keep_sessions` | `20` | 1–1000 | 서비스 시작 시 남길 후킹 세션 디렉터리(`hooks/<세션>/`) 수. 초과분은 오래된 순으로 삭제. 개수와 무관하게 보존하는 세션: 상태 파일이 참조하는 세션(지정 증적, 현재 점검 결과), 앱·기기별 복원 후보(`hooks.restore_hours` 안의 최신 3개), 최신 세션의 직전 복원 원본, 남는 세션의 파일 증적이 아직 가리키는 원본 세션. 이전 세션의 관측(스크립트별 최신 `hooks.max_events`건)과 그 파일 증적은 복원 때 새 세션으로 이월되어 원본 삭제 뒤에도 유지되고, 그보다 오래된 이벤트는 원본 세션과 함께 삭제. 하드 링크를 지원하지 않는 파일 시스템에서는 파일 증적을 세션당 256 MiB 까지 복사하고, 넘는 파일의 원본 세션은 그 이벤트가 버퍼(`hooks.max_events`)에서 밀려날 때까지 보존. 상태 파일이 손상되어 `.bak` 이 만들어지면 그때까지 시작한 세션은 `.bak` 을 지울 때까지 모두 보존 |

`traffic:` — 프록시 트래픽 수집·분석 (`TrafficConfig`; `traffic.ingest_token` 은 환경 변수 `XRAYGUN_INGEST_TOKEN` 이 우선)

| 키 | 기본값 | 범위 | 설명 |
|---|---|---|---|
| `traffic.enabled` | `false` | bool | 트래픽 서비스·`/api/flows*`(없으면 404)·`flow.*` 플러그인(없으면 `skip`)·대시보드 트래픽 패널 |
| `traffic.proxy_tool` | `mitmproxy` | `mitmproxy` \| `burp` \| `caido` | CA 내려받기 주소·기본값·안내 문구 선택 |
| `traffic.proxy_listen` | `127.0.0.1:8080` | `host:port` | 기기가 접속할 프록시 리스너. `wifi`/`wireguard` 전송에 루프백이면 시작 경고 (`transport: … 에서 proxy_listen 이 루프백 → 기기 도달 불가 …`) |
| `traffic.transport` | `usb` | `usb` \| `wifi` \| `wireguard` \| `manual` | `xraygun proxy set` 기본값과 안내 |
| `traffic.ca_file` | 비움 | 경로 (PEM/DER X.509) | 프록시 CA. 비우면 mitmproxy 기본 경로(존재할 때만), Burp/Caido 는 CLI 에서 `--file` 필요. 해석 불가 시 `traffic.ca_file 인증서 해석 실패: …` |
| `traffic.ingest_token` | 비움 | 16자 이상 | `POST /api/flows` Bearer 토큰 (`traffic.ingest_token 은 16자 이상 문자열`). 비우면 127.0.0.1 요청만 수락. `doctor --json` 은 `설정됨 (N자)` 로 표시 |
| `traffic.allow_remote_ingest` | `false` | bool (`ingest_token` 필수) | 루프백 외 피어 수락. 권장은 mitmdump 를 같은 호스트에서 실행하거나, 운영자가 관리하는 다른 호스트라면 그 호스트에서 `ssh -L 8765:127.0.0.1:8765` 터널로 접속. xraygun 서버 포트는 점검 대상 기기로 `adb reverse` 금지: 기기의 모든 앱이 루프백 피어로 인증 없는 제어 API 에 도달 (13절) |
| `traffic.max_flows` | `5000` | 100–200000 | 메모리 링 |
| `traffic.body_limit` | `262144` | 0–4194304 | 메시지별 디스크 보존 마스킹 본문 바이트 (`flows/bodies/`) |
| `traffic.body_preview` | `4096` | 0–65536 | 메모리·목록 응답 미리보기 바이트 |
| `traffic.persist` | `true` | bool | `evidence_dir/flows/flows.jsonl` 기록 (256 MB 회전, 5세대) |
| `traffic.watch_dir` | 비움 | 경로 | 프록시 내보내기 감시 디렉터리 (`*.har *.xml *.json *.csv *.mitm *.txt *.log`, 3초 정지 후 가져오기, `imports.json` 으로 중복 방지). 없으면 시작 경고 |
| `traffic.import_dirs` | `[]` | 경로 목록 | `POST /api/flows/import` 가 읽을 수 있는 추가 디렉터리 (프로젝트·증적 디렉터리는 항상 허용) |
| `traffic.first_party_hosts` | `[]` | 호스트 글롭 목록 | 1차 도메인. 비우면 `target.api_hosts`, 그다음 정적 분석 호스트(`source.grep` URL, NSC 도메인, ATS 예외 도메인) |
| `traffic.ignore_hosts` | `[]` | 호스트 글롭 목록 | 저장·판정 제외 |
| `traffic.min_attribution` | `0.6` | 0.0–1.0 | 앱 귀속 점수 판정 임계 |
| `traffic.mask_mode` | `full` | `full` \| `partial` | `partial` 은 JWT 헤더·클레임 유지(서명·민감 클레임 마스킹). 끄는 값은 없음 |
| `traffic.pii_markers` | `[]` | 각 4자 이상 | 점검자가 앱에 입력한 테스트 값. 원문·URL 디코딩·JSON 이스케이프 해제·base64 변형으로 비교해 `<marker:k>` 로 치환하고 이름만 기록. 후킹 페이로드와 `pii_markers` 를 선언한 스크립트(`sdk_data_*`)에도 전달. 애드온이 원본에서 이미 가린 자격증명 값(인증 헤더, 비밀번호·토큰 키의 값)은 서버의 마커 비교 대상이 아니므로 마커는 일반 입력 필드 값으로 고른다 |
| `traffic.tracker_list` | 비움 | 파일 경로 | `flow.hosts` 의 추적 도메인 목록 (DuckDuckGo TDS / Exodus JSON / 도메인 목록). 내장 목록은 없음 |
| `traffic.foreground_sampler` | `false` | bool | 캡처 세션 중 1초 간격 전면 앱 샘플링 (Android `dumpsys activity`), 귀속 보강 (선택) |
| `traffic.uid_lookup` | `true` | bool | Android 소켓 소유자 UID 귀속. 클라이언트 주소가 루프백이 아닌 실시간 플로우(`wifi`·`wireguard`·`manual` 전송, 클라이언트 소스 포트를 싣는 mitmproxy 애드온 경로)가 들어오면 기기 `/proc/net/tcp`·`tcp6` 를 최대 1초 간격으로 읽고(셸 권한으로 못 읽으면 `adb root`·`su`) 클라이언트 소스 포트와 맞춘 뒤 `pm list packages -U` 로 패키지 확인. 대상 앱 UID → `exact`, 공유 UID(대상 앱 포함) → `strong`, 다른 앱 → 근거만 기록. 표에 없는 앱 UID 는 그 UID 로 패키지 표를 즉시 다시 읽은 뒤 판단. SDK 샌드박스 UID(20000–29999)는 소유 앱 UID(UID − 10000)로 판정, 격리 프로세스 UID(90000–99999)는 판별 불가 사유와 근거만. 같은 명령으로 읽은 `boot_id` 가 바뀌면(다른 기기·재부팅) UID 표·소켓 관측 초기화. `usb` 전송(`adb reverse`, 루프백 클라이언트)·iOS 는 미적용 |
| `traffic.wireguard_apps` | `[]` | 패키지 이름 목록 (64개 이하) | `transport: wireguard` 에서 WireGuard 앱의 Included Applications 로 지정한 패키지. 대상 앱 하나만 선언하면 `traffic.wireguard_peer` 에서 온 플로우는 `exact` (소켓 소유자 조회가 가능한 Android 기기는 조회 결과까지 보류, 측정한 소유자가 다른 앱이면 근거만), 다른 앱이 함께 있거나 대상 앱이 없으면 근거만 기록. Android 대상에만 적용 (iOS 대상은 선언 무시). 다른 전송 방식·iOS 대상·대상 앱 누락은 시작 경고 |
| `traffic.wireguard_peer` | `10.0.0.1` | 유니캐스트 IP 주소 | WireGuard 터널 안 기기 주소 (mitmproxy WireGuard 모드가 내려 주는 클라이언트 설정의 `Address`). 루프백·미지정·멀티캐스트·브로드캐스트 주소는 설정 오류 (`traffic.wireguard_peer 는 기기 WireGuard 터널 주소(유니캐스트 IP, 예: 10.0.0.1) → 루프백·미지정·멀티캐스트·브로드캐스트 주소 불가 (현재 값: …)`) |
| `traffic.auto_session` | `true` | bool | 서비스 시작 시 활성 캡처 세션이 없으면 `자동 시작` 세션(`ca_trust: unknown`) 시작. 운영자 세션 시작 시 교체 |
| `traffic.import_max_mb` | `64` | 8–2048 | `json.load` 기반 가져오기(HAR, Caido JSON) 파일 상한 |
| `traffic.bodies_max_mb` | `1024` | 64–65536 | `flows/bodies/` 상한 (시작·회전 시 정리) |
| `traffic.scan_binary` | `true` | bool | 바이너리 본문의 출력 가능 구간을 마커·민감 패턴으로 검사 (`(binary 추출)` 표기, 확인필요 상한) |

증적 디렉터리 구성 (`target.evidence_dir` 아래; 모든 참조는 POSIX 상대 경로로 기록되어 대시보드 `/evidence/<경로>` 로 열린다)

| 경로 | 내용 |
|---|---|
| `screenshots/`, `ipa/<이름>/`, `artifact.json` | 스크린샷(`keep` 개 보관), IPA 추출본, `xraygun pull` 의 아티팩트 기록 |
| `hooks/<세션 id>/session.json` | 후킹 세션 기록(schema `xraygun.hooks/1`: 패키지, 기기, 시작 시각, 부착 시간, 시각 차이, 복원 출처, 재부착 이력, 상태 전이). 세션 id `hk-<YYYYmmdd-HHMMSS>-<pid>`, 최신 `hooks.keep_sessions`개(기본 20) 세션 보관(예외는 위 표의 `hooks.keep_sessions`) |
| `hooks/<세션 id>/<스크립트>.jsonl`, `<스크립트>.log` | 마스킹된 후킹 이벤트(1줄 1건; 중복 병합 건수는 100회 단위마다 즉시, 그 사이 변화는 10초 주기와 세션 종료 시 `evidence_count` 줄로 기록; 이전 세션에서 이월한 파일의 새 경로는 `evidence_path` 줄)와 스크립트 로그 |
| `hooks/<세션 id>/<스크립트>/<seq:06d>_<파일명>`, `crash_<ts>.txt` | 스크립트의 파일 증적(HTML·JS·SVG 류 이름에는 `.txt` 추가), 크래시 보고(1 MiB 이하) |
| `hooks/lint-cache.json` | 스크립트 sha256 별 검증 결과 캐시 |
| `flows/flows.jsonl`, `flows.<n>.jsonl` | 마스킹된 플로우(schema `xraygun.flows/1`, 256 MB 회전, 5세대) |
| `flows/bodies/<sha 앞 2자>/<sha>.txt` | 마스킹된 전체 본문(`traffic.body_limit` 이하, `traffic.bodies_max_mb` 상한) |
| `flows/sessions.json`, `flows/imports.json` | 캡처 세션(schema `xraygun.sessions/1`), 가져오기 기록(재가져오기 방지) |
| `flows/device_state.json`, `flows/ca_install.token`, `flows/ca_install_<ts>.log` | 기기 프록시·CA 변경 기록(`proxy restore` 근거), 시스템 CA 주입 확인 토큰, 주입 실행 로그 |
| `flows/demo_device.json` | 시뮬레이션 기기(`target.device: demo`)의 프록시·CA 상태(schema `xraygun.demo_device/1`: `settings`, `adb reverse`, push 파일, 주입 CA). CLI 호출(`proxy`·`ca`·`doctor`·`pull`)과 서버 엔진(`adb.proxy_settings` 등)이 같은 파일을 읽어 `proxy set` → `proxy status`, `ca uninstall` → `ca check` 결과가 명령·재시작 사이에 이어진다. 첫 상태 변경 때 생성(조회 명령은 생성하지 않음), 삭제하면 초기 상태 |
| (증적 디렉터리 밖) `.xraygun/.server.json` | 실행 중 서버 표식(pid·url). `state_file` 디렉터리(`state_file: null` 이면 증적 디렉터리의 상위)에 두어 `GET /evidence/` 로 제공되지 않는다. `serve`/`start` 는 같은 증적 디렉터리에 살아 있는 서버가 있으면 `실행 중인 서버 감지 ({url}, 같은 증적 디렉터리) → 다른 프로젝트 파일·증적 디렉터리·포트 사용 또는 기존 서버 종료 (…)` 로 거부하고(`--demo` 는 예외), `flows import -p`·`hooks run -p` 의 오프라인 쓰기 가드도 이 표식을 읽는다. 종료 시(Ctrl-C·SIGINT, SIGTERM 은 종료 코드 143) 자기 pid 의 표식만 삭제 |

경로 규칙: `~` 를 확장하고, 상대 경로는 설정 파일이 있는 디렉터리를 기준으로 해석한다. `target` 아래의 알 수 없는 키는 `extra` 로
옮겨지므로 위 `extra.*` 키는 `target` 바로 아래에 적어도 된다. `engine` 매핑의 알 수 없는 키·범위 밖 값은
`프로젝트 설정 파일 해석 실패: engine 에 알 수 없는 키: ...` / `engine.max_parallel 은 1 이상 64 이하의 정수 (현재 값: ...)` 오류로 종료한다.
`xraygun.yaml` 은 실행 중 재로드되지 않으므로 설정을 바꾸면 서버를 다시 시작한다 (입력 파일 내용 변경은 `watch_inputs` 가 감지).

### 4.3 Android 정적 분석 입력 준비

기기에서 APK 를 추출하고 디컴파일하는 과정은 `xraygun pull` 이 대신한다.

```bash
xraygun pull -p xraygun.yaml --list                 # 설치된 서드파티 패키지·버전 목록 (target.package 선택용)
xraygun pull -p xraygun.yaml --decompile --update
```

- `pm path [--user <u>] <pkg>` 로 base APK 와 split APK 를 모두 추출한다 (기본 위치 `<프로젝트>/.xraygun/apk/`, `--out DIR` 로 변경).
  base.apk 는 이름으로 식별하므로 `pm path` 출력 순서에 의존하지 않는다.
- 추출 직후 `<evidence_dir>/artifact.json` 을 저장한다: 패키지, base 경로, sha256, 크기, `dumpsys package` 의 versionName/versionCode/
  minSdk/targetSdk/debuggable, `apksigner verify --print-certs` 의 서명자(SHA-256 지문·DN·서명 스킴, 미설치면 notes), split 목록
  (각 sha256·설정 split 여부), 사용자, 기기, 수집 시각. 엔진은 시작 시 이 파일을 `target.apk` 의 해시 또는 경로와 대조해 일치할 때만
  병합하고 리포트의 "아티팩트" 절에 싣는다 (5.1절).
- `--decompile`: base.apk 와 feature split(`split_config.*` 제외 — ABI·언어·밀도 split 은 코드가 없음)을 각각 apktool →
  `<out>/decompiled/apktool_<이름>/AndroidManifest.xml`, jadx → `<out>/decompiled/jadx_<이름>/sources` 로 디컴파일한다. 도구가 없으면
  설치 안내만 출력하고 계속 진행한다. jadx 는 일부 클래스 실패 시 종료 코드 1 을 돌려주므로 `sources/` 존재 여부로 성공을 판단한다.
- 권장 `target` 값(`apk` = base.apk, `manifest` = base 의 apktool 출력, `source_dir` = `<out>/decompiled`, feature split 이 있으면
  `extra.manifests`)을 설정 파일 기준 상대 경로로 출력하며, `--update` 는 설정 파일의 `target` 을 갱신한다 (`extra` 는 기존 값과 병합,
  YAML 재직렬화로 주석은 유지되지 않음). `--json` 은 `{package, user, paths, base, artifact, artifact_path, suggest, decompile}` 을 출력한다.

수동으로 준비할 때의 명령

```bash
adb shell pm path com.example.app                      # package:/data/app/.../base.apk (split 포함)
adb pull /data/app/.../base.apk ./work/base.apk
apktool d -f -o ./work/apktool ./work/base.apk         # AndroidManifest.xml, res/xml/*.xml, apktool.yml(sdkInfo)
jadx -d ./work/jadx ./work/base.apk                    # sources/ (Java), resources/
```

```yaml
target:
  apk: work/base.apk
  manifest: work/apktool/AndroidManifest.xml      # res/xml 과 apktool.yml 은 같은 디렉터리에서 자동 탐색
  source_dir: work/jadx/sources                   # apktool 이 없으면 manifest: work/jadx/resources/AndroidManifest.xml (res/xml 포함) 사용 가능
  extra:
    manifests: [work/apktool_split_feature/AndroidManifest.xml]   # feature split 매니페스트 (선택)
```

- 앱 패키지 외 라이브러리 코드가 많으면 `source.grep` 의 `exclude_dirs`(트리 어디서나 제외할 디렉터리 이름)와 `exclude_prefixes`
  (루트 기준 경로 접두사, 예: jadx 출력의 `kotlin`, `kotlinx`, `sources/kotlin`)로 범위를 줄이고 증적의 파일 경로로 앱 코드 여부를 구분한다
  (항목 `howto`, 10.2절 참조). 디렉터리 이름 `kotlin` 을 `exclude_dirs` 에 넣으면 `app/src/main/kotlin` 같은 Gradle 소스 루트까지
  제외되므로 표준 라이브러리는 `exclude_prefixes` 로 제외한다.
- 빌드 환경이 있으면 `gradle.lockfile`, `build.gradle(.kts)` 를 `source_dir` 나 그 상위(프로젝트 루트 표지 파일이 있을 때)에
  두거나 `extra.sca_files` 로 지정해 `sca.osv` 인벤토리를 보강한다.
- `watch_inputs` 가 켜져 있으면 `manifest`·`apk`·`source_dir` 를 새 빌드로 교체했을 때 정적 점검이 자동으로 다시 실행된다. APK 해시가
  이전 실행과 다르면 시작 로그에 `아티팩트 변경 감지 ... 전체 재점검 필요` 경고가 남는다.

### 4.4 iOS 정적 분석 입력 준비

```bash
unzip -q App.ipa -d ./work/ipa                        # Payload/App.app
codesign -d --entitlements :- ./work/ipa/Payload/App.app   # macOS, 선택: 출력을 work/entitlements.plist 로 저장
```

```yaml
target:
  platform: ios
  package: com.example.app
  ipa: work/App.ipa                 # 또는 app_dir: work/ipa/Payload/App.app
  source_dir: work/src              # Swift/ObjC 소스가 있을 때 (source.grep 적용)
  extra:
    entitlements: work/entitlements.plist   # 코드서명 블록에서 추출되지 않을 때만
    process: BankApp                        # 로그 필터 프로세스명 (번들에서 읽지 못할 때만)
```

### 4.5 설정 예시

```yaml
# Android 실기기 (루팅, Burp 프록시 환경, 업무 프로필 설치 앱)
name: "모바일 뱅킹 앱 진단 (Android)"
checklist: mobile_masvs_ko
state_file: .xraygun/state.json
run_on_start: true
server: {host: 127.0.0.1, port: 8765}
engine: {max_parallel: 4, device_poll: 5, watch_inputs: true}
target:
  platform: android
  package: com.example.bank
  device: R3CT10ABCDE
  api_hosts: [api.example.com, auth.example.com:8443]
  apk: .xraygun/apk/base.apk
  manifest: .xraygun/apk/decompiled/apktool_base/AndroidManifest.xml
  source_dir: .xraygun/apk/decompiled
  extra:
    user: 10                        # 업무 프로필 (Secure Folder 는 150)
```

```yaml
# iOS 실기기 (비탈옥) + 복호화 IPA
name: "모바일 뱅킹 앱 진단 (iOS)"
target:
  platform: ios
  package: com.example.bank
  device: 00008110-000000000000001E
  api_hosts: [api.example.com]
  ipa: work/bank-decrypted.ipa
```

```yaml
# Android 실기기 + Frida 후킹 + mitmproxy 트래픽 (USB 전송)
name: "모바일 뱅킹 앱 진단 (Android, 동적)"
target:
  platform: android
  package: com.example.bank
  device: R3CT10ABCDE
  api_hosts: [api.example.com]
hooks:
  enabled: true                   # 루팅 기기 + 호스트 frida 와 동일 버전의 frida-server
  mode: attach                    # 초기화 구간(onCreate) 관측이 필요하면 spawn
  builtin: auto                   # 체크리스트 hook.* 스펙이 참조하는 내장 스크립트 + hooks/ 의 autorun 스크립트
  params:
    text_fields_android: {sensitive_hints: [password, pin, otp, 계좌, 주민]}
traffic:
  enabled: true
  proxy_tool: mitmproxy
  proxy_listen: 127.0.0.1:8080    # usb 전송: adb reverse + 기기 프록시 127.0.0.1:8080
  transport: usb
  first_party_hosts: ["*.example.com"]
  pii_markers: [tester01@example.com, "010-1234-5678"]   # 앱에 입력한 테스트 값 (값은 저장되지 않음)
  ingest_token:                   # 비우면 127.0.0.1 요청만 수락 (환경 변수 XRAYGUN_INGEST_TOKEN 우선)
```

## 5. 실행 방법

모든 명령은 `xraygun <명령> --help` 로 옵션을 확인한다. 서버 접속 명령은 `--server URL`(기본 `http://127.0.0.1:8765`)을 받고,
오류는 stderr 에 `오류: ...` 로 출력하며 종료 코드 1 을 돌려준다. 아래 예시는 모두 `--demo` 시뮬레이션으로 재현할 수 있다
(`--demo` 는 후킹·트래픽 시뮬레이션 `DemoFrida`/`DemoTraffic` 까지 켠다). 시뮬레이션 기기의 프록시·CA 상태는 작업 디렉터리
(`<임시 디렉터리>/xraygun-demo-<플랫폼>/evidence/flows/demo_device.json`)에 남아 `proxy set --demo --usb` 뒤의 `proxy status --demo`·`proxy probe --demo`·
`doctor --demo`·`serve --demo` 가 같은 상태를 본다 (`proxy restore --demo` 는 프록시 설정(전역 HTTP 프록시·`adb reverse`)만 되돌리고, `ca uninstall --demo` 로
바뀐 CA 상태까지 처음으로 돌리려면 파일 삭제). 시뮬레이션 트래픽 기록(`evidence/flows`)도 실제 프로젝트처럼 재시작 사이에 이어진다: 다음 `serve --demo` 는
플로우·캡처 세션·마커·가져오기 기록을 복원하고 `cap-demo` 를 재개하며 초기 HAR·이벤트는 처음 한 번만 재생한다 (로그 `시뮬레이션 기록 복원: 플로우 N건, 캡처 세션 M개 →
cap-demo 재개, …`). `--demo` 는 플랫폼 값(`android`|`ios`)을 선택 인자로 받으므로 바로 뒤의 파일·이름 인자를 플랫폼으로 해석해 `인자 --demo: 플랫폼 값 오류 …` 로
거부한다 → 인자를 `--demo` 앞에 두거나 플랫폼을 명시 (`xraygun flows import FILE --demo`, `xraygun flows import --demo android FILE`). 후킹·트래픽·기기 프록시·CA
명령 그룹(`hooks`, `flows`, `proxy`, `ca`)은 5.13–5.16절.

### 5.1 serve — 엔진 + API + 대시보드

```bash
xraygun serve                                # ./xraygun.yaml
xraygun serve -p bank-app.yaml --port 9000
xraygun serve --demo                         # Android 시뮬레이션 (기기·도구 불필요)
xraygun serve --demo ios --no-run-on-start   # iOS 시뮬레이션, 시작 시 자동 점검 생략
```

```
대시보드: http://127.0.0.1:8765
프로젝트: 시뮬레이션 프로젝트 (Android) / 체크리스트: 모바일 앱 취약점 진단 체크리스트 (...) (98개 항목)
대상: android com.example.demoapp / 백엔드: demo(시뮬레이션)
후킹 서비스: 미부착 (demo(시뮬레이션, Frida))
트래픽 분석: 수신 대기 (POST /api/flows, 토큰 미설정, 세션 0, 감시 없음)
종료: Ctrl-C
```

- 시작 전에 포트 바인드 가능 여부를 확인하고, 사용 중이면 `포트 사용 중: 127.0.0.1:8765 → --port 로 다른 포트 지정 또는 기존 x-raygun
  프로세스 종료` 오류로 종료한다 (권한 없음·바인드 불가 주소·호스트 해석 실패도 각각 안내 문구와 함께 종료 코드 1).
- 루프백(127.0.0.1, localhost, ::1)이 아닌 주소에 바인드하면 `대시보드: http://127.0.0.1:8765 (수신 주소 0.0.0.0:8765)` 로 접속 주소를
  표시하고, stderr 에 `주의: 0.0.0.0:8765 바인딩 → 인증 없는 대시보드가 네트워크에 노출됨, 신뢰할 수 있는 망에서만 사용`, 엔진 시작 로그에
  `서버가 0.0.0.0:8765 에 바인드됨 → 인증 없는 API·대시보드가 네트워크에 노출, 격리된 진단망에서만 사용`(warn) 을 남긴다 (`start` 도 동일).
- IPv6: `--host ::1`·`--host [::1]`(설정 `server.host` 도 같음) 모두 대괄호 없는 `::1` 로 바인드 검사·uvicorn 바인드를 하고, 접속 주소는
  대괄호 표기 `대시보드: http://[::1]:8765` (표식 `.server.json`·중복 서버 확인·`proxy addon-path` 의 `xraygun_url`·`ca install`/`ca check` 의
  세션 갱신이 같은 `ProjectConfig.server_url` 사용). IPv6 전체 바인드 `--host ::` 는 `대시보드: http://[::1]:8765 (수신 주소 [::]:8765)` 와
  노출 주의를 출력한다 (asyncio 가 IPv6 소켓을 V6ONLY 로 열어 `127.0.0.1` 로는 닿지 않음). 바인드 오류의 주소도 `[::1]:8765` 표기.
  이 검증 환경은 IPv6 소켓을 열 수 없어 실제 `[::1]` 바인드 시험(`tests/test_cli.py::test_real_server_binds_the_ipv6_loopback_from_the_bracketed_spelling`)은
  skip 되고, 바인드 인자·표기는 소켓 대역으로 확인했다.
- 엔진 시작 로그(대시보드·TUI 로그 패널, `xraygun watch`): `엔진 시작: ...`, 상태 파일이 있으면 `플러그인 누적 상태 복원: N건 (logcat
  커서·누적 탐지 수 등 이어서 집계)`, 기기 감시의 `기기 연결됨: adb -s <시리얼>`(ok) 또는 `기기 연결 해제: <사유>`(warn),
  `점검 환경 기록: [adb.device_info] ...`, `아티팩트 기록: base.apk sha256 <앞 12자> 버전 1.4.2 (manifest)`, 이전 실행과 해시가 다르면
  `아티팩트 변경 감지: ... 전체 재점검 필요`(warn), 입력 파일이 바뀌면 `입력 변경 감지: <경로> → 정적 점검 재실행`.
- `run_on_start` 가 켜져 있으면 첫 기기 상태 확인(최대 15초, 초과 시 `기기 상태 확인 지연(15초 초과) → 자동 점검 먼저 시작`)을 기다린 뒤
  자동 점검이 있는 모든 항목(잠금 항목 제외)을 1회 실행하고, 이후 `interval` 이 있는 플러그인을 주기적으로 실행한다. 종료(Ctrl-C) 시
  실행 중인 플러그인에 협조 중단을 요청하고 상태 파일을 저장한다(중단된 점검은 실행 전 판정 유지). 종료 중의 오류(재개하지 못한 앱 안내, 상태 저장 실패 등)는
  표준 오류에 출력한다.
- 백엔드 표기: `adb`, `adb -s <시리얼>`, `libimobiledevice`, `libimobiledevice -u <UDID>`, `demo(시뮬레이션)`(Android 시뮬레이션),
  `demo(시뮬레이션, iOS)`.
- 후킹·트래픽 서비스가 켜져 있으면 시작 출력에 `후킹 서비스: {상태} ({설명})`(실기기는 `frida 17.26.2 → R3CT10ABCDE (usb)` 형태)와
  `트래픽 분석: 수신 대기 (POST /api/flows, 토큰 설정|미설정, 세션 N, 감시 DIR|없음)` 줄이 붙고, 설정 로더의 시작 경고(`설정 경고: 후킹 스크립트 디렉터리 없음: …
  → xraygun hooks init 으로 생성`, `트래픽 감시 디렉터리 없음: …`, 루프백 리스너 + Wi-Fi 전송)는 stderr 와 엔진 로그에 1회 남는다. 엔진 로그에는 `hook`/`flow`
  분류 줄(`후킹 서비스 연결 시작: 기기 …, 대상 …, 모드 …`, `후킹 세션 부착: pid … → 스크립트 N개 적용 시작`, `스크립트 적용: …`, `사용자 스크립트 자동 연결: … → … (hook.observe)`,
  `후킹 관측 복원: 세션 …`, `트래픽 가져오기: … → N건`, `캡처 세션 없음 → xraygun flows session start`)이 추가되며 대시보드 로그 필터 `후킹`/`트래픽` 로 거른다.

웹 대시보드(`http://127.0.0.1:8765/`) 구성: 상단 바(프로젝트, 대상 + 아티팩트 표기(`v1.4.2 · 3653965d885b`, 툴팁에 경로·크기·버전 출처),
백엔드, 체크리스트, 기기 연결 상태 배지(`기기 연결됨` / `기기 미연결 · <시각> 부터` / `시뮬레이션` / `기기 상태 확인 전`, 툴팁에 사유와
점검 환경 한 줄), 서버 연결 상태, 서버 시각, 테마 전환) / KPI 타일(진행률, 취약(상 건수 병기), 확인필요, 양호, 미점검·점검중(부제에
`점검중 N · 대기 M · 오류 K`), 해당없음) / 분류별 현황 막대(행 클릭 시 분류 필터) / 도구 모음(검색과 `증적 포함` 선택(증적 줄·플러그인별
요약까지 검색), 분류·상태·방식·심각도·플랫폼 필터, 전체 자동점검, 리포트(.md)·스냅샷(JSON) 다운로드) / 정렬 가능한 항목 표(상태 셀은
`점검중` > `대기`(실행 슬롯 대기) > `기기 대기`(기기 미연결 보류) > 판정 상태 순으로 표시, Enter 상세, ArrowUp/Down 이동, `/` 검색,
Esc 상세 닫기) / 상세 패널(표준 매핑 링크, 입력 경로(`target` 의 source_dir·manifest·apk·ipa·app_dir), 설명, 점검 절차, 자동 점검
결과·다음 실행과 플러그인별 펼침(증적 줄 전체·`data` 값), 증적, 증적 파일 갤러리(PNG 는 인라인 썸네일, 그 외 링크, `/evidence/<상대 경로>`),
비고 입력과 자동 점검 요약, 판정 버튼 양호·취약·확인필요·해당없음·초기화, 재점검, 이력(종류 표기)) / 하단 실시간 로그(레벨 필터와
`기기` 분류 필터, 일시정지, 지우기, 접기; 항목 ID 가 있는 줄은 항목 열기 — 플러그인의 `ctx.log` 줄도 항목에 연결됨). 요약 영역(KPI·분류별
현황)은 접을 수 있고 창 높이가 낮으면 기본으로 접힌다.

후킹·트래픽 화면 요소 (서비스가 켜진 경우): 상단 바의 상태 칩 `후킹 {상태}`(툴팁 pid·스크립트·이벤트 수)와 `트래픽 N건 · TLS 실패 N`(활성 캡처 세션이 없으면 `트래픽 N건 · 세션 없음`; 클릭 시 해당 패널) /
하단 카드의 패널 탭 `로그 · 후킹 · 트래픽`(`role=tab`; ArrowLeft/Right·Home/End 로 이동, 선택은 브라우저에 기억) / `후킹` 패널: 상태 줄(상태, pid, 적용·오류 스크립트 수, frida 호스트·기기 버전, 우회 배지),
스크립트 칩(클릭 필터), 이벤트 표(시각 · 스크립트 · 종류 · API · 인자 · 태그 · 항목 · 횟수; 종류 라벨 `시작/증적/판정/판정(항목)/로그/파일/진행`, 항목 버튼은 상세 열기),
버튼 `부착 · 분리 · 재시작 · 스크립트 적용… · 프로브 실행 · 일시정지 · 지우기`(재시작은 `관측 버퍼를 비우고 새 세션 시작 → 계속 진행`, 프로브는 `프로브 스크립트는 런타임
보호가 있는 앱을 종료시킬 수 있음 → 관측 완료 후 실행` 확인; `스크립트 해제…` 선택은 적용된 사용자·프로브·우회 스크립트와 가장 나중에 적용된(`load_seq` 최대) 관측 스크립트 하나만 나열하고 그 밖의 관측 스크립트는
세션 재시작으로 해제; 우회(technique) 스크립트가 적용되면 상태 줄에 `우회 {이름}` 배지) /
`트래픽` 패널: 캡처 세션 제어 줄(활성 세션 표시, 이름·비고 입력, CA 신뢰 선택 `미확인 · 미설치 · 사용자 저장소 · 시스템 저장소`, `TLS 하한 하향` 체크, 기기 신뢰 변경 입력,
`재지정` 체크 = `flows session update --retag`, 버튼 `세션 시작 · 세션 갱신 · 세션 종료`; 이름을 비우면 CA 신뢰 단계 라벨 `CA 미설치 단계`·`사용자 저장소 단계`·`시스템 저장소
단계`·`CA 미확인 단계`, 갱신은 비어 있지 않은 이름·비고만 보냄), 도구 모음(호스트·종류·귀속·세션(`세션 없음 (N)` 포함)·플래그 필터, `호스트 목록` 토글, 일시정지), 플로우 표(시각 · 종류 · 메서드 · 호스트 · 경로 · 상태 · TLS · 귀속 · 플래그;
`더 보기` 페이징), 플로우 상세(요청 · 응답 · TLS · 귀속 · 토큰(JWT) · 민감 패턴 · 세션·출처, `전체 본문(마스킹) 불러오기`, `플로우 JSON 복사`; 귀속 절은 수준·`근거`
다음에 근거 객체가 있을 때 `소켓 소유자 UID`·`WireGuard 앱별 터널`·`후킹 접속 조인` 줄, 5.14절), 호스트 인벤토리
(호스트 · 분류 · 건수 · 복호화 · 핸드셰이크 실패 · 평문 · 민감 · 최초 · 최근). 표 영역이 좁으면(예: 1440px 화면에서 항목 상세와 플로우 상세를 함께 연 상태) 경로 열 폭을
먼저 확보: 800px 미만은 메서드·TLS·플래그 열을 숨기고 메서드를 경로 앞에 표기, 520px 미만은 귀속 열도 숨김(값은 플로우 상세에 표시), 호스트 인벤토리는 최초·최근
시각 열부터 숨김, 패널 폭이 720px 미만이면 플로우 상세를 표 아래로 배치.
후킹·트래픽 패널의 버튼은 묶음(`부착 · 분리 · 재시작`, `일시정지 · 지우기`, `세션 시작 · 세션 갱신 · 세션 종료`, `호스트 목록 · 일시정지`)
단위로만 줄바꿈: 캡처 세션 제어는 1줄(활성 세션 표시, 세션 이름)과 2줄(CA 신뢰, TLS 하한 하향, 기기 신뢰 변경, 비고, 재지정, 버튼 묶음),
1440px 화면에서 항목 상세와 플로우 상세를 함께 열어도 후킹 동작 줄·세션 값 줄·필터 줄이 각각 한 줄이고, 더 좁으면 입력·필터만 다음 줄로
내려가며 버튼 묶음은 첫 줄 오른쪽 끝 유지 (세션·플래그 필터는 폭 상한, 선택 값 전체는 툴팁).
후킹 이벤트 표도 표 영역 800px 미만에서 태그·횟수 열 숨김(값은 API 칸 툴팁의
이벤트 요약 줄). 활성 캡처 세션이 없을 때의 배너 `캡처 세션 없음 → xraygun flows session start`(세션 제어 줄의 `세션 시작`
으로 시작) / 항목 상세의 새 절 `후킹 관찰`(항목에 연결된 스크립트의 최근 이벤트 20건), `트래픽`(`flow.*` 결과가 근거로 삼은 플로우 버튼), `수동 지정 증적`(열기·해제;
저장소에서 사라진 대상은 `증적 삭제됨 → 증적 파일 참조` 로 표시하고 열기 비활성) /
플로우 상세와 후킹 이벤트 행의 `증적 지정…` 버튼은 항목 선택·비고 입력 대화상자를 열어 `POST /api/items/{id}/pins` 로 수동 지정 증적을 기록한다 (집계·초기화에도 유지,
리포트 `수동 지정 증적` 줄). 빈 상태 문구: `후킹 서비스 비활성 (hooks.enabled: false)`, `후킹 이벤트 없음 → 앱 기능 수행 후 확인`, `플로우 없음 → 프록시 애드온 연결(xraygun
proxy addon-path) 또는 내보내기 파일 가져오기(xraygun flows import)`, `트래픽 분석 비활성 (traffic.enabled: false)`.

- 재점검 버튼: 수동 판정 고정 항목에서는 `수동 판정 고정 항목 → 잠금 해제 후 자동 점검 결과로 교체, 자동 결과 없으면 수동 판정 유지 (확인 시 진행)`
  확인 대화상자를 거친 뒤 `?unlock=true` 로 요청하고, 취소하면 `재점검 취소 (수동 판정 고정 유지)` 를 표시한다. 확인 없이 보낸 요청이 409 로 거부되면
  `재점검 거부: <서버 사유> → 재점검 버튼 재클릭 시 잠금 해제 확인` 을 표시한다. 자동 점검이 없는 수동 항목은 버튼이 비활성화되고, 실행한 자동 점검이 전부
  미수행이면 수동 판정이 유지된다.
- 잠금 항목의 자동 점검 영역은 카운트다운 대신 `수동 판정 고정 (주기 점검 보류)` 를 표시한다 (`next_run` 이 null).
- WebSocket 이 끊기면 지수 백오프(1→2→4→8→10초)로 자동 재접속하며 "지금 재접속" 버튼을 제공한다. 서버는 연결마다 첫 메시지로 전체
  스냅샷을 보내므로 재접속 후 별도의 스냅샷 요청을 보내지 않고 첫 스냅샷으로 재동기화하며, 대시보드 자체 기록(`[대시보드]` 접두어의
  연결 끊김·재접속·요청 실패 로그)은 스냅샷 재동기화 뒤에도 시각순으로 합쳐 유지된다. 서버 연결 상태 배지와 기기 연결 상태 배지는 별개다.

REST API (브라우저 교차 출처 요청은 `Origin` 검사로 차단, 비브라우저 클라이언트는 허용)

| 메서드·경로 | 동작 |
|---|---|
| `GET /api/snapshot` | 전체 스냅샷 (프로젝트, 대상, 백엔드, 체크리스트, 표준 제목·URL 맵, 항목, 요약, `device`, `environment`, `artifact`, `engine`, 최근 로그 200건) |
| `GET /api/summary` | 집계만 (`counts`, `running`(실제 실행 중 항목 수), `queued`(슬롯 대기 수), `device` 포함) |
| `GET /api/items`, `GET /api/items/{id}` | 항목 페이로드 (정의 + `group_title` + `state` + `running` + `queued` + `device_wait` + `next_run` + `files[{check, path, url}]`). `next_run` 은 다음 주기 실행까지의 초이며 잠금 항목은 null. 없는 ID 는 404 `알 수 없는 항목: ...` |
| `GET /api/device` | `{device{connected, detail, since}, environment, artifact, engine{max_parallel, device_poll, watch_inputs, watch_mode, hooks, traffic}}`. `engine.hooks` 는 후킹 요약 `{enabled, state, state_ko, pid, scripts(로드된 스크립트 수), events, device_reachable}`, `engine.traffic` 은 트래픽 요약 `{enabled, flows, sessions(세션 수), active_session{id, name, started, auto, ca_trust}, tls_failed, cleartext}` (서비스 없으면 null). 스크립트 목록·머리말 `params`·1차 도메인 같은 상세 값은 싣지 않음 → 전체 상태는 `GET /api/hooks`, `GET /api/flows/stats`, 스냅샷 `hooks`·`traffic` |
| `GET /evidence/{path}` | `target.evidence_dir` 아래의 실제 파일(스크린샷, `hooks/<세션>/…`, `flows/flows.jsonl` 등)을 `Cache-Control: no-store` 로 제공. 이미지(`.png/.jpg/.jpeg/.gif/.webp`)는 인라인, 텍스트(`.txt/.log/.jsonl/.json/.md/.csv`)는 `text/plain`, 그 외(`.html/.js/.svg/.xml` 포함)는 `application/octet-stream` 내려받기 (`X-Content-Type-Options: nosniff`). 경로 정규화 후 `..`·절대 경로·드라이브 문자·심볼릭 링크로 밖을 가리키는 요청과 없는 파일은 404 `증적 파일 없음 (evidence_dir 아래의 기존 파일만 제공)`. 기록 중인 파일(후킹 `*.jsonl` 등)은 요청 시점 크기의 사본으로 제공 (`Content-Length` = 본문 길이, 전송 중 덧붙은 기록은 다음 요청에 포함, Range 요청 미지원) |
| `POST /api/items/{id}/status` `{status, note, by}` | 수동 판정·비고. `status: null` 이면 비고만 변경, 빈 문자열 비고는 점검자 비고 삭제. 잘못된 상태 값·`running` → 400. 이력 종류: 상태 변경 `manual`, 같은 상태 확정 `confirm`, 비고만 `note` |
| `POST /api/items/{id}/run?unlock=false` | 항목 재점검(비동기, 응답 `{ok, item, unlock}`). 잠금 항목은 `unlock=true` 가 아니면 409 `수동 판정 고정 항목 → 잠금 유지 (자동 결과로 교체하려면 unlock=true 지정)`, 자동 점검 없는 수동 항목은 400 `수동 점검 항목 (자동 점검 없음)` |
| `POST /api/run-all?include_locked=false` | 전체 자동 점검 (기본은 잠금 항목 제외, `include_locked=true` 면 잠금 해제 후 포함) |
| `GET /api/checks` | 플러그인 목록 (name, description, platforms) |
| `GET /api/report.md` | Markdown 리포트 (후킹 세션·캡처 세션 표·호스트 인벤토리·우회 구간을 보강해 렌더링) |
| `POST /api/items/{id}/pins` `{action: pin\|unpin, kind: flow\|hook, ref, note}` | 플로우(`f-…`) 또는 후킹 이벤트(`hk-…:<seq>`)를 항목의 수동 지정 증적으로 기록·해제 (응답은 항목 페이로드, `item` 이벤트 발행). 404 `알 수 없는 증적 참조: …`, 400 `지정 증적 상한 초과 (50건)` |
| `GET /api/hooks` · `GET /api/hooks/scripts` · `GET /api/hooks/events?script=&item=&kind=&since=&limit=` · `GET /api/hooks/scripts/{name}/source` | 후킹 세션 상태(`HookService.status()` + `scripts`), 스크립트 카탈로그, 이벤트 조회(`{events, last_seq}`, 1000건 이하; `since=0`(기본)은 최신 `limit` 건을 오름차순으로, `since>0` 은 그 seq 뒤의 증분; `item=` 은 그 항목을 지목한 이벤트와 그 항목에 연결된 스크립트(머리말 `items`, 스펙 `scripts`, 최근 `hook.*` 결과)의 항목 미지정 이벤트), 스크립트 원문(`text/plain` 내려받기). `{name}` 은 내장·프로젝트 이름 또는 프로젝트 상대 경로(`custom/sub_observe.js`; 절대 경로·`..` 는 400). 서비스가 없거나 꺼져 있으면 404 `후킹 서비스 비활성 (hooks.enabled: false)` |
| `POST /api/hooks/attach` `{mode}` · `/detach` · `/restart` `{mode}` · `/import` `{session}` · `/probe` · `/scripts/{name}/load` `{params}` · `/unload` · `/post` `{message}` | 세션 제어와 스크립트 적용(`{name}` 은 이름 또는 프로젝트 상대 경로, `mode` 는 `attach`·`spawn`·null 만: 400). 409 `이미 부착된 세션 → 분리 후 재시도`, `전환 진행 중 → 완료 후 재요청`, `후킹 서비스 종료 중 → 서버 재시작 후 재요청`, `관측 스크립트 해제·재적용은 세션 재시작으로 수행 → xraygun hooks restart`, `패키지 불일치: …`; 404 `알 수 없는 스크립트: …`, `복원할 후킹 세션 없음: …`; 422 `훅 스크립트 검증 실패` + `issues` |
| `POST /api/flows` (애드온 수신) | `xraygun.flow/1` 이벤트 1건 또는 `{"schema", "events": [...]}` 배치 (gzip/deflate 허용). 루프백 피어만 수락(`traffic.allow_remote_ingest` 로 확장, 토큰 필수), `Authorization: Bearer` 토큰 비교, `Content-Length` 필수(411), 본문 8 MiB·500건 상한(413), 압축 해제 32 MiB(413), 대기열 포화 429. 응답 `{ok, accepted, rejected[{index, reason}], session}` |
| `GET /api/flows?session=&host=&kind=&scheme=&status=&tag=&attr_min=&since=&until=&q=&limit=&offset=` · `GET /api/flows/{id}?body=preview\|full` · `GET /api/flows/stats?session=` · `GET /api/flows/hosts?session=` · `GET /api/flows/sessions` | 플로우 목록(`{total, flows}`, limit 500 이하)·상세(마스킹 본문, `full` 은 디스크의 전체 마스킹 본문)·통계·호스트 인벤토리·캡처 세션 목록(`{active, sessions}`). 서비스가 없으면 404 `트래픽 분석 비활성 (traffic.enabled: false)` |
| `POST /api/flows/session` `{action: start\|stop\|update\|mark\|resume, id, name, ca_trust, tls_floor_lowered, transport, tweaks, notes, marker, retag}` · `POST /api/flows/import` `{path, kind, session, responses, force}` | 캡처 세션 제어(409 `진행 중인 캡처 세션 {id} → 먼저 종료`, 404 `알 수 없는 캡처 세션: …`; `stop` 은 `flow.*` 스펙 전체를 `flow-end` 로 재평가)와 파일 가져오기(`ImportReport`; 400 `가져오기 경로 허용 범위 밖 → traffic.import_dirs·프로젝트·증적 디렉터리만 허용`, 404 `가져오기 파일 없음: …`; `force: true` 는 이미 가져온(sha256 동일) 파일 재가져오기). `update` 의 `retag: true` 는 CA 신뢰 변경 시 다른 신뢰 상태로 수락된 플로우도 새 값으로 재지정 |
| `WS /ws` | 첫 메시지 `snapshot`, 이후 `item`·`log`·`device` 이벤트와 서비스 이벤트 `hook`(세션 상태 전이·10초 주기 카운터), `hook_events`(250 ms 배치, 100건 이하), `flows`(500 ms 배치, `added` 50건 이하 + `stats{flows, hosts, tls_failed, cleartext, sensitive, active_session, last_ts, unsessioned, warning}`). `item` 이벤트는 발행 시각 `ts`(상태 갱신 시각 `state.updated_at` 과 별개)와 `summary` 를, `device` 이벤트는 연결 상태 변화(첫 확인 포함)와 점검 환경 수집 완료(`environment` 포함)를, `log` 이벤트는 `category`(hook/flow/device)를 담는다. 클라이언트가 `"snapshot"` 을 보내면 재전송 |

요청 인자 검증 실패는 422 `{"detail": "요청 인자 형식 오류: query limit → 정수 필요", "issues": [{loc, type, message}]}`(`필수 필드 누락: …`, `본문 JSON 해석 실패`
등 한국어 한 줄)로 돌아온다. 모든 HTTP 응답(index, `/static/*`, `/evidence/*`, API, 404 응답 포함)에 보안 헤더 `Content-Security-Policy: default-src 'self';
script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self' ws: wss:; object-src 'none'; base-uri 'none';
frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` 가 붙는다 (대시보드는 인라인 스크립트·스타일
없이 동작). 상태 변경 POST 와 `/ws` 는 `Origin` 헤더가 있으면 요청 `Host` 와 같은 출처여야 하며, 불일치(`null`·비정상 Origin 포함) 시 403
`교차 출처 요청 거부 (Origin 헤더가 서버 주소와 불일치)`, WebSocket 은 핸드셰이크 거부(1008)로 응답한다. Origin 이 없는 CLI·TUI 요청은 허용한다.
모든 요청과 `/ws` 의 `Host` 헤더는 IP 주소·`localhost`(`*.localhost` 포함)·서버 바인드 이름(`--host` 의 DNS 이름, 루프백 외 바인드면 장비 호스트명)만
통과하고 그 밖의 이름은 400 `허용되지 않은 Host 헤더 → DNS 재바인딩 차단, IP 주소·localhost·서버 바인드 이름으로 접속 (그 밖의 이름은 create_app(allowed_hosts) 등록)`
(WS 는 1008)로 거부한다 (DNS 재바인딩 차단; Host 헤더가 없는 HTTP/1.0 요청은 허용). 다른 DNS 이름으로 접속하려면 IP 주소를 쓰거나 임베딩 호출자가
`create_app(allowed_hosts=…)` 로 등록한다.

### 5.2 start — 단일 프로세스 (엔진 + 대시보드 + TUI)

```bash
xraygun start -p xraygun.yaml
xraygun start --demo ios --port 9001
```

TUI 가 엔진 수명을 관리하고 대시보드 서버를 같은 프로세스의 task 로 실행한다. 헤더에 대시보드 주소와 기기 연결 상태가 표시되며
TUI 종료(`q`) 시 서버와 엔진이 함께 종료된다. 시작 전 바인드 확인과 비루프백 바인드 경고는 `serve` 와 같고, 기동 후 서버가 실패하면
(경합 등) 헤더에 `대시보드 시작 실패` 를 표시하고 TUI 는 대시보드 없이 계속 동작한다.

### 5.3 tui — 실행 중인 서버에 접속

```bash
xraygun tui                                   # http://127.0.0.1:8765
xraygun tui --server http://127.0.0.1:9000
```

레이아웃: 헤더(프로젝트·대상·백엔드·서버 연결 상태·기기 연결 상태(`기기 연결됨` / `기기 미연결 (사유)` / `시뮬레이션`)·대시보드 주소;
폭이 부족하면 프로젝트명·백엔드부터 생략) / 좌: 요약(진행률, 상태별 건수, 분류별 현황, 점검 환경 한 줄(모델·버전·SDK·빌드 유형과
아티팩트 파일명·버전·sha256 앞자리)) / 중앙: 검색 입력 + 항목 표(ID, 항목, 심각도, 방식, 상태(`점검중` > `대기` > `기기 대기` > 판정),
최근 점검, 요약) / 우: 상세(표준 매핑 제목, 입력 경로, 설명, 점검 절차, 자동 점검 목록·최근 결과·플러그인별 증적 줄 수와 `data`
압축 표기·다음 실행, 증적, 증적 파일 경로(최대 10개), 비고와 자동 요약, 이력(종류 표기), 잠금 여부) / 하단: 실시간 로그 / 푸터(키 안내).
좁은 터미널(120열)에서는 요약 패널을 접어 건수를 표 위 한 줄로 보여 주고 요약 열을 생략하며, 160열 미만에서는 푸터를 압축 표기하고 140열 미만에서는 푸터 키를 두 줄로 나눈다.

| 키 | 동작 | 키 | 동작 |
|---|---|---|---|
| `g` | 양호 | `r` | 선택 항목 재점검. 수동 판정 고정 항목은 요청하지 않고 `<ID>: 수동 판정 고정 항목 → 잠금 해제 재점검은 R(Shift+r)` 안내 |
| `v` | 취약 | `R` (Shift+r) | 잠금 해제 재점검: 고정 항목의 수동 판정을 자동 점검 결과로 교체 (`unlock=true`; 자동 점검이 전부 미수행이면 수동 판정 유지). 잠금 없는 항목은 일반 재점검. 푸터에는 `r/R 재점검` 한 항목으로 표시 |
| `c` | 확인필요 | `a` | 전체 자동점검 (잠금 항목 제외) |
| `n` | 해당없음 | `f` | 상태 필터 순환 (항목이 있는 상태에서만 정지) |
| `u` | 미점검(초기화, 잠금 해제, 다음 틱에 전체 스펙 재실행) | `p` | 플랫폼/그룹 범위 필터 순환 |
| `e` | 비고 입력 (Enter 저장, Esc 취소) | `/` | 검색 입력 포커스 (`Esc` 로 표 복귀) |
| `q` | 종료 | `s` / `l` | 상세 패널 / 로그 패널 토글 |
| `h` | 하단 패널 순환 로그 → 후킹 → 트래픽 (푸터에 표시되지 않는 숨은 키, 알림 `하단 패널: {로그\|후킹\|트래픽}`) | | |

- 자동 점검이 없는 수동 항목에 `r`/`R` 을 누르면 `자동 점검이 없는 수동 항목 → 재점검 대상 아님` 안내만 한다. 잠금 항목의 상세 패널은
  `잠금: 수동 판정 고정 (자동 점검 결과 미반영) · r 재점검 거부, 잠금 해제 재점검은 R(Shift+r)` 과 `주기 점검 보류 (수동 판정 고정)` 을 표시한다.
- 기기 미연결로 보류된 항목은 상세에 `실행 상태: 기기 미연결 대기 (재연결 시 실행)`, 슬롯 대기 항목은 `실행 상태: 대기 (실행 슬롯 대기)` 를
  직전 판정과 함께 표시한다.
- 후킹·트래픽 (서버가 서비스를 켠 경우): 요약의 점검 환경 블록에 `후킹 {상태} · pid … · 스크립트 N · 이벤트 M` 과 `트래픽 N건 · 세션 {id|없음} · 평문 C · TLS 실패 T · CA …` 줄이
  붙고, 활성 캡처 세션이 없으면 `캡처 세션 없음 → xraygun flows session start` 경고 줄이 표시된다. 하단 패널을 `h` 로 `후킹` 으로 바꾸면 이벤트 스트림
  (`[시각] 스크립트 종류 API(인자) [태그] → 항목`), `트래픽` 으로 바꾸면 플로우 줄(`[시각] 종류 METHOD 호스트경로 → 상태 TLS 귀속=수준`)이 흐른다. 상세 패널에는
  증적 파일 다음에 `후킹 관찰 (N)`(항목에 연결된 스크립트·항목을 지목한 이벤트 최근 10건, 없으면 `hook.*` 결과의 증적 줄), `트래픽 (N)`(`flow.*` 결과의 증적 줄),
  `수동 지정 증적 (N)` 절이 추가된다. 후킹 세션 상태가 바뀌면 `후킹 세션 {상태}: {상세}` 알림이 뜬다 (증적 지정은 CLI·대시보드의 동작).
- 로그 패널은 스냅샷을 받을 때마다 서버 로그 버퍼로 다시 채우되, TUI 자체 기록(연결 끊김·재접속·요청 거부 등 최근 20건)을 시각순으로 합쳐
  함께 다시 쓴다. 이벤트 스트림이 끊기면 2초 후 재접속한다. 서버가 남기는 항목 판정 로그(`<ID> <항목>: <상태> - <요약>`)는 요약을
  160자에서 자르고 잘린 경우에만 끝에 `…` 를 붙이므로(대시보드 로그도 동일), 전체 요약은 상세 패널의 비고·자동 점검 결과에서 확인한다.

### 5.4 watch — 이벤트 스트림 (기록·CI 용)

```bash
xraygun watch                                 # 무제한
xraygun watch --level fail --timeout 600      # 취약·오류 이벤트만 10분간
xraygun watch --level warn | tee session.log
```

```
2026-11-12T19:10:27+00:00 INFO  -              스냅샷 수신: 시뮬레이션 프로젝트 (Android) / 항목 98개 / 진행률 53% / 취약 26 확인필요 38 양호 19 미점검 2
2026-11-12T19:10:33+00:00 INFO  PLATFORM-13    스크린샷 저장: /tmp/xraygun-demo-android/evidence/screenshots/com.example.demoapp_20261112_191036_665390.png
2026-11-12T19:10:33+00:00 FAIL  AUTH-08        AUTH-08 세션 종료 후 민감 데이터 접근 가능: 취약 - [adb.prefs_plaintext] 내부 저장소에 평문 민감정보 추정 5건 → ...
2026-11-12T19:10:33+00:00 FAIL  AUTH-08        취약   [adb.prefs_plaintext] 내부 저장소에 평문 민감정보 추정 5건 → 기기 접근(루팅·백업 추출) 시 자격증명·개인정보 직접 노출; ...
2026-11-12T19:10:33+00:00 WARN  PLATFORM-13    PLATFORM-13 Android 화면 캡처·백그라운드 스냅샷 보호 미적용: 확인필요 - [adb.screenshot] 화면 캡처 저장 → ...
```

한 줄 형식은 `시각 레벨 항목ID 상태 비고` (항목 이벤트, 시각은 이벤트 발행 시각 `ts`) 또는 `시각 레벨 항목ID(없으면 -) 메시지` (로그,
플러그인의 `ctx.log` 줄은 항목 ID 를 가짐). 레벨은 `info < ok < warn < fail < error` 이며 항목 상태는 `양호→ok`, `확인필요→warn`,
`취약→fail`, `오류→error` 로 환산된다. `--level warn` 이상에서는 스냅샷·점검중·기기 연결 줄이 제외되어 판정 변화만 남는다. `device`
이벤트 자체는 출력하지 않으며 기기 연결 상태는 `기기 연결됨`/`기기 연결 해제` 로그 줄로 확인한다. 서버가 종료되면 `서버 연결 종료` 를
출력하고 0 으로 끝난다. 후킹·트래픽 서비스 이벤트도 같은 스트림에 `[hook]`/`[flow]` 접두어로 실린다: `hook` 이벤트는 `상태 부착됨 (…) / 기기 … / frida
호스트 … 기기 … (일치) / 스크립트 N (로드됨 M) / 관찰 K건 / 우회 없음` 한 줄, `hook_events` 는 이벤트마다 `[hh:mm:ss] {스크립트} {종류} {API}({인자}) [{태그}] →
{항목}`, `flows` 는 머리 줄 `트래픽 수신 {n}건 / 누적 … / 호스트 … / TLS 실패 … / 평문 … / 민감 … / 세션 …` 과 행마다 `[hh:mm:ss] {종류} {METHOD} {URL} → {상태}
(귀속={수준})`, `stats.warning` 이 있으면 WARN 줄. 분류가 있는 서비스 로그는 `[hook]`/`[flow]`/`[device]` 접두어가 붙는다 (`xraygun hooks events --follow`,
`xraygun flows watch` 는 각 스트림만 출력).

### 5.5 status — 현재 상태 표

```bash
xraygun status
xraygun status --group STORAGE,NETWORK --status 취약     # 상태는 영문 코드 또는 한글 표시명
xraygun status --wide                                     # 비고를 말줄임 없이 표시
xraygun status --json                                     # /api/snapshot 원문 (device·environment·artifact·engine 포함)
```

```
프로젝트: 시뮬레이션 프로젝트 (Android) / 체크리스트: ... (v1.0)
대상: android com.example.demoapp / 백엔드: demo(시뮬레이션) / 서버: http://127.0.0.1:8765 / 시각: 2026-11-12T19:10:26+00:00
진행률 53% (45/85) | 양호 19 | 취약 26 (상 16) | 확인필요 38 | 미점검 2 | 점검중 0 | 해당없음 13 | 오류 0
저장소 (MASVS-STORAGE) (STORAGE)

 ID           항목                                     심각도   방식        상태       최근 점검        비고
 STORAGE-01   내부 저장소 민감 데이터 비암호화 저장    상       자동+수동   취약       11-12 19:09:33   [source.grep] 민감 데이터 평문 저장 API 사용 …
 STORAGE-02   iOS Data Protection 클래스 미적용 ...    중       자동+수동   해당없음   -                대상 플랫폼(android)에 해당 없음
 ...
항목 8개 표시 (그룹 STORAGE,NETWORK) (상태 취약)
```

진행률은 `판정완료(양호+취약) / 적용 대상(전체 - 해당없음)` 이다. 수동 판정으로 고정된 항목은 상태 뒤에 `(고정)` 이 붙는다. `점검중` 은
플러그인 스레드가 실제로 실행 중인 항목이며, 실행 슬롯을 기다리는 항목은 직전 판정 상태로 표시된다(대기 여부는 `--json` 의 `queued`).

### 5.6 set / note — 수동 판정과 비고

```bash
xraygun set STORAGE-01 fail --note "shared_prefs 에 세션 토큰 평문 저장 확인" --by 홍길동
xraygun set STORAGE-03 양호                      # 한글 표시명 허용 (양호|취약|확인필요|해당없음|미점검)
xraygun set STORAGE-03 pending                  # 초기화: 잠금 해제, 자동 결과·증적·비고·누적 상태 삭제 후 전체 스펙 재실행 예약
xraygun note NETWORK-01 "Burp 로 피닝 우회 시도 예정"
xraygun note NETWORK-01 ""                      # 점검자 비고 삭제 → 자동 점검 요약 표시로 복귀
```

```
STORAGE-01 내부 저장소 민감 데이터 비암호화 저장: 취약 (수동 판정 고정) - 비고: shared_prefs 에 세션 토큰 평문 저장 확인
STORAGE-03 외부·공유 저장소 민감 데이터 비암호화 저장: 양호 (수동 판정 고정) - 비고: [adb.file_permissions] 앱 데이터 디렉터리에 ...
STORAGE-03 외부·공유 저장소 민감 데이터 비암호화 저장: 미점검 (잠금 해제)
NETWORK-01 Android 평문 통신 허용 설정: 취약 (잠금 해제) - 비고: Burp 로 피닝 우회 시도 예정
```

- `pass|fail|review|na` 로 설정하면 항목이 잠금(`locked`)되어 자동 점검·주기 점검이 판정을 덮어쓰지 않고 주기 예약도 제거된다
  (`next_run` null). `pending` 은 잠금을 풀고 결과·증적·자동 요약과 플러그인 누적 상태(logcat 커서, 누적 탐지 건수, `집계 시작` 시각,
  기기 보류 목록)를 초기화한 뒤, 항목에 자동 점검이 있고 (`run_on_start` 이거나 이미 실행된 적이 있으면) 다음 스케줄러 틱(1초)에 1회성
  스펙을 포함한 전체 스펙을 `auto(reset)` 으로 다시 실행한다 (정적 결과가 비는 일이 없도록). 자동 시작이 꺼져 있고 한 번도 실행되지
  않은 항목은 주기 스펙만 정상 주기로 재예약한다. `running` 과 알 수 없는 값은 `알 수 없는 상태 값 'running' → 사용 가능: pass(양호),
  fail(취약), review(확인필요), na(해당없음), pending(미점검)` 오류로 거부된다.
- 점검자가 입력한 비고(`note_manual`)는 자동 점검이 보존하며, 자동 집계 요약은 `auto_summary` 로 상세 패널의 "자동 점검 요약"과
  리포트에 별도로 남는다. 비고가 없으면 `note` 에 자동 요약이 그대로 표시된다.
- 이력(`history`)은 상태가 바뀔 때(`auto`/`manual`)뿐 아니라 같은 상태로 확정했을 때(`confirm`)와 비고만 바꿨을 때(`note`)도 남는다.
  리포트의 항목 절은 `confirm`·`note` 이력 최근 10건을 싣는다 (12절).
- `--by` 는 판정자 표기(이력·리포트의 `판정:` 열)로, 기본값은 `cli`(TUI 는 `tui`, 대시보드는 `dashboard`).

### 5.7 run — 자동 점검 실행

```bash
xraygun run STORAGE-07 NETWORK-01        # 항목 지정 (여러 개 가능)
xraygun run STORAGE-01                   # 수동 판정 고정 항목 → 409 거부 (잠금 유지), 종료 코드 1
xraygun run STORAGE-01 --include-locked  # 고정 항목의 잠금을 풀고 자동 결과로 교체 (unlock=true)
xraygun run --all                        # 자동 점검이 있는 전체 항목 (잠금 항목 제외)
xraygun run --all --include-locked       # 잠금 항목도 잠금 해제 후 자동 결과로 교체 (include_locked=true)
```

```
STORAGE-07: 자동 점검 실행 요청 완료
NETWORK-01: 자동 점검 실행 요청 완료
오류: STORAGE-01: 수동 판정 고정 항목 → 잠금 유지 (자동 결과로 교체하려면 unlock=true 지정) → --include-locked 지정 시 잠금 해제 후 실행
STORAGE-01: 자동 점검 실행 요청 완료 (수동 판정 고정 항목이면 잠금 해제)
전체 자동 점검 실행 요청 완료 (수동 판정 고정 항목 제외)
진행 상황 확인: xraygun watch 또는 xraygun status
```

실행은 비동기 요청이므로 결과는 `watch`, `status`, TUI, 대시보드에서 확인한다. 여러 항목 중 일부가 거부되어도 나머지는 계속 요청하며
하나라도 거부되면 종료 코드 1 이다. 자동 점검이 없는 수동 항목(PRIVACY-06 등)은 `서버 응답 오류 400: 수동 점검 항목 (자동 점검 없음)`,
항목 ID 와 `--all` 이 모두 없으면 `실행할 항목 ID 를 지정하거나 --all 옵션 사용` 으로 거부된다. `--include-locked` 는 수동 판정만
해제하고 비고·증적은 유지한 채 자동 결과로 교체하며(실행한 자동 점검이 전부 미수행(skip)이라 교체할 자동 결과가 없으면 수동 판정·잠금을 그대로 유지하고
미수행 사유만 `auto_summary` 에 기록, 로그 `<ID> <제목>: 자동 점검 조건 미충족 → 수동 판정 유지 (…)`), 결과·증적·누적 상태까지 지우려면 `set ITEM pending` 을 사용한다 (초기화 후 전체
스펙이 자동으로 다시 실행된다). 기기 연결이 끊긴 상태의 요청은 기기 플러그인을 보류하고(`기기 미연결 대기`) 정적 플러그인만 실행한다.

### 5.8 report — 리포트 저장

```bash
xraygun report                                   # Markdown 을 표준 출력으로
xraygun report -o reports/bank-android.md
xraygun report --format json -o reports/bank-android.json
```

```
리포트 저장: reports/bank-android.md (md, 225628 bytes)
```

형식은 12절 참조. 리포트는 서버의 현재 스냅샷을 그대로 반영하므로 수동 확정을 마친 뒤 생성한다.

### 5.9 items — 체크리스트 항목과 표준 매핑 (오프라인)

```bash
xraygun items --demo                               # 내장 체크리스트 전체 (98개)
xraygun items --demo ios --group STORAGE           # 그룹 필터 (쉼표 구분)
xraygun items --platform ios --json                # JSON: description, howto, checks(interval·timeout 포함), tags(covers:<코드>) 포함
xraygun items --checklist my_checklist.yaml        # 임의 YAML
```

체크리스트 선택 순서: `--checklist` > `-p`/`--demo` 의 프로젝트 설정 > `./xraygun.yaml` > 내장 기본(`mobile_masvs_ko`). 표에는
ID, 항목, 심각도, 방식, 플랫폼, MASVS, MASWE, MASTG, Top10 이 나오고 설명·점검 절차는 `--json` 으로 확인한다.

### 5.10 checks / checklists / standards

```bash
xraygun checks                                     # 자동 점검 플러그인 50개 (이름, 플랫폼, 설명)
xraygun checklists                                 # 내장 체크리스트 (이름, 버전, 그룹·항목 수)
xraygun standards MASVS-STORAGE-1 MASWE-0006 MASTG-TEST-0226 M9
```

```
 ID                제목                                       구분                 분류             MASVS 매핑                           플랫폼         URL
 MASVS-STORAGE-1   MASVS-STORAGE-1                            MASVS 컨트롤         MASVS-STORAGE    MASVS-STORAGE-1                      android, ios   https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-1/
 MASWE-0006        Sensitive Data Not Excluded From Backup    MASWE                MASVS-STORAGE    MASVS-STORAGE-2                      android, ios   https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0006/
 MASTG-TEST-0226   Debuggable Flag Enabled in the Android...  MASTG 테스트 (v2)    static, code     MASVS-RESILIENCE-4, MASVS-PLATFORM-2 android        https://mas.owasp.org/MASTG/tests-beta/android/...
 M9                Insecure Data Storage                      Mobile Top 10 2024   OWASP Mobile ... -                                    android, ios   https://owasp.org/www-project-mobile-top-10/...
MASWE-0006: CWE: 212, 313
MASTG-TEST-0226: MASWE: MASWE-0063
```

알 수 없는 ID 는 `오류: 알 수 없는 표준 ID: ...` 로 보고하고 종료 코드 1 을 돌려준다. 표준 인덱스는 패키지에 포함된
`xraygun/standards/maswe.json`, `mastg_tests.json` 이므로 네트워크가 필요 없다.

### 5.11 pull — 설치 패키지 조회·APK 추출 (Android)

```bash
xraygun pull -p xraygun.yaml --list                # 설치된 서드파티 패키지 목록 (target.package 선택용)
xraygun pull -p xraygun.yaml                       # 추출만 (<프로젝트>/.xraygun/apk/) + artifact.json
xraygun pull -p xraygun.yaml --out work/apk --decompile --update
xraygun pull -p xraygun.yaml --json                # 기계 처리용 (--list 와 함께 쓰면 목록, 아니면 추출·artifact 정보)
```

```
설치된 서드파티 패키지 3개 (adb -s R3CT10ABCDE, 기본 사용자, pm list packages -3 -f)
 패키지                 버전    APK 경로
 com.example.demoapp    1.4.2   /data/app/~~Zx1Q==/com.example.demoapp-abc==/base.apk
 com.example.other      3.0.1   /data/app/~~Qw9E==/com.example.other-def==/base.apk
 com.topjohnwu.magisk   27.0    /data/app/~~Mg1K==/com.topjohnwu.magisk-ghi==/base.apk
대상 선택: xraygun.yaml 의 target.package 에 패키지명 기재 (업무 프로필·Secure Folder 앱은 target.extra.user 에 사용자 id 지정)
```

```
APK 추출: com.example.demoapp (adb -s R3CT10ABCDE, Android 사용자 10) → work/apk
추출 파일 3개
 파일                         크기               비고
 base.apk                     12,345,678 bytes   base APK (디컴파일 대상)
 split_config.arm64_v8a.apk   2,345,678 bytes    설정 split(ABI·언어·밀도) → 디컴파일 제외
 split_feature_loan.apk       1,234,567 bytes    feature split (디컴파일 대상)
산출물 정보 저장: .xraygun/evidence/artifact.json
  package: com.example.demoapp
  path: work/apk/base.apk
  sha256: 3653965d885bf85411f4a4e22fd101335c9887252dc18ed69c8e247718b5e9ee
  size: 12345678
  version: 1.4.2 (versionCode 142)
  sdk: minSdk 21, targetSdk 28
  debuggable: False
  signer: SHA-256 9f2a...
  splits: 2개
  collected_at: 2026-11-12T19:11:38+00:00
디컴파일 실행 (apktool, jadx): 2개 APK → work/apk/decompiled/apktool_<이름>, jadx_<이름>
- [base] apktool 디코딩 완료: work/apk/decompiled/apktool_base
- [base] jadx 디컴파일 완료: work/apk/decompiled/jadx_base/sources
- [split_feature_loan] apktool 디코딩 완료: work/apk/decompiled/apktool_split_feature_loan
- [split_feature_loan] jadx 디컴파일 완료: work/apk/decompiled/jadx_split_feature_loan/sources
xraygun.yaml target 권장 값:
  apk: work/apk/base.apk
  manifest: work/apk/decompiled/apktool_base/AndroidManifest.xml
  source_dir: work/apk/decompiled
  extra:
    manifests:  # feature split 매니페스트 (manifest.* 플러그인이 base 와 병합)
      - work/apk/decompiled/apktool_split_feature_loan/AndroidManifest.xml
설정 파일 갱신: xraygun.yaml (target.apk, target.manifest, target.source_dir, target.extra.manifests) - YAML 재직렬화로 주석은 유지되지 않음
```

- `--list` 는 `pm list packages -3 -f [--user <u>]` 와 `dumpsys package packages` 의 versionName 을 표로 보여 준다 (`target.package` 미설정
  상태에서도 동작). 버전 조회에 실패하면 버전 열을 생략한다.
- 추출 파일 표의 파일 열은 추출 디렉터리 기준 이름 (디렉터리 전체 경로는 `APK 추출: … → <디렉터리>` 줄): 긴 작업 경로에서도 파일 이름이 표 열 폭에서
  갈라지지 않음. 전체 경로는 `--json` 의 `paths`·`base` 와 artifact.json 의 `path`.
- 추출·디컴파일·artifact.json 의 세부는 4.3절. apksigner 가 없으면 `signer: 미수집` 과 `note: apksigner 미설치 → ...` 가 표시된다.
- iOS 대상(`APK 추출은 Android 대상에서만 지원 (현재 platform: ios)`), `target.package` 미설정(`--list` 로 확인 안내), 기기에 패키지가 없으면
  (`기기에 패키지 X 미설치 (pm path 결과 없음) → xraygun pull --list 로 패키지명·설치 사용자 확인`) 오류로 종료한다. `--update` 는 `-p FILE`
  프로젝트에서만 동작한다 (`--demo` 불가). `--demo` 는 시뮬레이션 백엔드가 돌려주는 가짜 APK 로 흐름만 확인한다.

### 5.12 doctor — 환경 점검

```bash
xraygun doctor -p xraygun.yaml
```

```
진단 환경 점검 - 프로젝트 모바일 뱅킹 앱 진단 (android com.example.bank)
 구성 요소           용도                                                  플랫폼    상태                  경로 / 상세
 adb                 Android 기기 연결, 동적 점검, APK 추출                android   설치                  /usr/bin/adb
 idevice_id          iOS 기기 식별 (UDID 목록)                             ios       미설치
 ...
 apksigner           APK 서명자 지문 수집 (xraygun pull 의 artifact.json)  android   미설치
 androguard          APK 직접 분석 (매니페스트, META-INF) - Python 패키지   android   미설치
 Android 기기        adb 연결 상태 (target.device)                         android   연결됨                adb -s R3CT10ABCDE
 기기 사용자         기기 사용자 프로필(pm list users)과 점검 대상 사용자   android   사용자 2개            0(Owner), 10(Work profile) / 대상 사용자 10 (target.extra.user)
 기기 모니터         기기 연결 상태 감시 주기 (engine.device_poll, 서버 실행 중 동작)   android   5초 주기   max_parallel=4, watch_inputs=on
iOS 기기 점검(idevice* 도구)은 macOS/Linux 또는 WSL2 환경에서 수행 (libimobiledevice 공식 Windows 배포본 없음)
미설치/미연결 7건: idevice_id, ideviceinfo, ideviceinstaller, idevicesyslog, idevicescreenshot, apksigner, androguard → 해당 플랫폼 점검에 필요한 항목만 조치
조치
  idevice_id, ideviceinfo, idevicesyslog, idevicescreenshot: libimobiledevice 설치 후 PATH 등록 (Debian/Ubuntu: apt install libimobiledevice-utils, macOS: brew install libimobiledevice; Windows: 공식 배포본 없음 → WSL2 의 Ubuntu 에 apt 설치 후 usbipd-win 으로 기기 연결)
  apksigner: Android SDK Build-Tools 설치 후 build-tools/<버전> 을 PATH 등록 (Windows: %LOCALAPPDATA%\Android\Sdk\build-tools\<버전>); 선택 사항
  ...
```

기기 행의 상태는 `연결됨`, `미연결`, 시뮬레이션이면 `연결됨 (시뮬레이션)` 이고, 상세에는 백엔드 표기와 미연결 사유(`기기 2대 이상 연결 →
target.device 에 adb 시리얼 지정 필요`, `기기 미승인 상태 → 기기 화면에서 USB 디버깅 허용 필요`, iOS 의 `연결된 iOS 기기 없음 (USB 연결/
신뢰 설정 확인)` 등)가 표시된다. `기기 사용자` 행은 `target.extra.user` 가 기기 사용자 목록에 없거나 형식이 잘못되면 조치 문구로 알린다.
프로젝트 설정이 없으면 `기기 연결 상태는 프로젝트 설정(-p FILE 또는 --demo)이 있을 때 점검` 안내와 함께 도구 설치 여부만 표시하고,
모두 갖춰지면 `모든 구성 요소 설치 및 연결 확인` 을 출력한다.

후킹·트래픽 행 (환경 행 `frida`·`브리지 번들`·`mitmdump`·`iOS 프록시·CA 안내` 는 항상, 기기·설정 행은 프로젝트가 있을 때; 서비스가 꺼져 있으면 `비활성 (hooks.enabled: false)` 로만 표기):

```
 frida                 Frida 런타임 계측 (Python 패키지 17.x)       android   설치                                   v17.26.2
 브리지 번들           Java/ObjC/Swift 브리지 (Frida 17, 내장 번들)  android   정상                                   java 7.0.13 · objc 8.0.6 · swift (frida-tools 14.13.1)
 frida-server (기기)   기기 frida-server 도달성·버전 (target.device) android   도달                                   기기 R3CT10ABCDE frida-server 17.26.2 / 호스트 17.26.2 (일치)
 후킹 스크립트         hooks/ 디렉터리 스크립트 수와 검증 결과       android   정상                                   내장 31, 프로젝트 2, 오류 0
 mitmdump              mitmproxy 실시간 전송 애드온·.mitm 재생 (선택) android  설치                                   /usr/local/bin/mitmdump
 프록시 리스너         traffic.proxy_listen 수신 여부                android   수신                                   127.0.0.1:8080
 기기 프록시           전역 HTTP 프록시·adb reverse 상태             android   설정됨                                 전역 HTTP 프록시 설정: 127.0.0.1:8080 (settings global http_proxy) / adb reverse tcp:8080 tcp:8080
 프록시 CA 신뢰        프록시 CA 의 기기 저장소 설치 상태 (traffic.ca_file) android 사용자                            hash c8750f0d / 프록시 CA 신뢰 상태: 시스템 저장소 미설치, 사용자 저장소 설치 …
 iOS 프록시·CA 안내    iOS 는 수동 설정                              ios       수동                                   xraygun proxy guide --ios 절차 수행 (Wi-Fi 수동 프록시, 프로파일 설치, 인증서 신뢰 설정 전체 신뢰)
 트래픽 수신           POST /api/flows 활성·토큰·세션                android   활성 (127.0.0.1 전용)                  활성 세션 cap-20261113-101500 / 리스너 127.0.0.1:8080 (USB(adb reverse))
```

- `frida` 는 `importlib` 로 패키지 존재와 버전을, `브리지 번들` 은 내장 번들의 sha256 이 `MANIFEST.json` 과 일치하는지를, `frida-server (기기)` 는 frida 의 기기 열거와
  `adb shell /data/local/tmp/frida-server --version`(최선 노력)으로 도달성·버전 일치를, `후킹 스크립트` 는 머리말 검증 오류 수를, `프록시 리스너` 는 0.5초 TCP 접속을,
  `기기 프록시`·`프록시 CA 신뢰` 는 `xraygun proxy status`·`xraygun ca check` 의 결과를, `트래픽 수신` 은 `traffic.enabled`·토큰·세션 상태를 표시한다. 조치 문구는
  Android 행마다 `Windows:` 절을 포함한다 (예: `pip install 'xraygun[hooks]' (frida 17.x; 기기 frida-server 와 동일 버전). Windows: 동일 명령 (win_amd64 휠), Android 는
  adb 서버 경유, iOS 는 iTunes/Apple Devices 의 Apple Mobile Device Support(usbmuxd) 필요`). `--json` 의 `project.hooks`/`project.traffic` 은 설정 전체를 싣되
  `remote_token`·`ingest_token` 과 `hooks.params` 의 민감 이름 키(`password`·`api_key`·`auth_token` 등)는 `설정됨 (N자)`, `traffic.pii_markers`·`hooks.params` 의
  `pii_markers` 는 `<marker:k>` 자리표시자로 가린다.

### 5.13 hooks — 후킹 스크립트와 Frida 세션

```bash
# 오프라인 (-p FILE 또는 --demo)
xraygun hooks init [-p FILE]                                  # hooks/ + README.md + example_observe.js.disabled 생성 (덮어쓰지 않음, 기존 디렉터리는 '후킹 스크립트 디렉터리 확인: …')
xraygun hooks list [-p FILE | --demo] [--builtin] [--json]    # 이름 · 출처 · 모드 · 플랫폼 · 항목 · autorun · 검증 (--builtin: 내장 전체)
xraygun hooks lint [-p FILE | --demo] [FILE ...] [--builtin] [--json]  # 프로젝트 hooks/ 검사 (내장 59개는 --builtin 으로 포함): 머리말·구문(compile_script)·Frida 17 호환, 오류 시 종료 코드 1
xraygun hooks new NAME [--platform android|ios|both] [--items ID,...] [--mode custom|observe] [--template basic|java-method|objc-method|native-export]
xraygun hooks run [-p FILE | --demo] [--script REF ...] [--duration SEC] [--mode attach|spawn] [--json]  # 서버 없이 부착 → 관찰 → 요약 표
# 서버 접속 (--server URL)
xraygun hooks status [--json]                                 # 세션 상태 한 줄 + 스크립트 표 (GET /api/hooks)
xraygun hooks attach [--mode attach|spawn] | detach | restart [--mode attach|spawn]
xraygun hooks import SESSION_ID                               # 이전 세션(hooks/<id>/)의 관측을 현재 버퍼에 병합
xraygun hooks load NAME [--param K=V ...] [--yes] | unload NAME  # 스크립트 적용·해제 (technique 는 관련 항목 판정 보류 안내, probe 는 확인 질의: --yes 로 생략)
xraygun hooks probe [--yes]                                   # hook_detection_probe_<platform> 즉시 적용 (확인 질의)
xraygun hooks events [--script NAME] [--item ID] [--kind evidence|finding|verdict|log|file|progress|hello] [--since SEQ] [--limit N] [--follow] [--timeout SEC]
xraygun hooks pin SEQ --item ID [--session ID] [--note TEXT] | unpin SEQ --item ID [--session ID]  # 후킹 이벤트를 항목의 수동 지정 증적으로
```

```
$ xraygun hooks list --demo
후킹 스크립트 (android)
 이름                           출처       모드     플랫폼         항목                              autorun   검증
 crypto_params_android          내장       관측     android        CRYPTO-01, CRYPTO-02, CRYPTO-03, CRYPTO-04, CRYPTO-08, STORAGE-04, CRYPTO-12   예   정상
 hook_detection_probe_android   내장       프로브   android        RESILIENCE-10, RESILIENCE-19      아니오    정상
 ...
 custom_demo                    프로젝트   사용자   android, ios   STORAGE-01                        예        정상
후킹 스크립트 32개 (내장 31, 프로젝트 1, 비활성 0)
프로젝트 스크립트 디렉터리: /tmp/xraygun-demo-android/hooks (내장 전체 목록: xraygun hooks list --builtin)

$ xraygun hooks run --demo --duration 4
내장 스크립트 자동 선택 31개 (체크리스트 hook.* 스펙 기준): accessibility_android, biometric_android, clipboard_android, crypto_params_android, …
후킹 서비스: demo(시뮬레이션, Frida) / 모드 attach / 관찰 4.0초
[14:39:26] INFO  후킹 서비스 연결 시작: 기기 demo, 대상 com.example.demoapp, 모드 attach
[14:39:26] INFO  후킹 관측 복원: 세션 hk-20261113-143803-4242, 이벤트 67건 (0.0시간 전) → 새 세션 hk-20261113-143926-4242 에 병합
[14:39:26] INFO  후킹 세션 부착: pid 4242 (Demo App) → 스크립트 31개 적용 시작
[14:39:26] INFO  스크립트 적용: storage_writes_android (Frida 17.26.2, QJS)
…
부착됨 pid 4242 (Demo App)
[14:39:31] storage_writes_android 증적 android.app.SharedPreferencesImpl$EditorImpl.putString(auth_token, <masked:28>) [prefs-write, plaintext, plaintext-sensitive] → STORAGE-01
[14:39:31] crypto_params_android 증적 javax.crypto.Cipher.getInstance(AES) [cipher, ecb-default] → CRYPTO-01
[14:39:31] sdk_data_android 증적 com.google.firebase.analytics.FirebaseAnalytics.setUserId(<marker:1>) [sdk-call, marker] → PRIVACY-09
[14:39:31] custom_demo 판정(항목) review 사용자 스크립트 관측: 민감 키 auth_token 저장 호출 → 저장 값 암호화 여부 수동 확인 → STORAGE-01
…
[14:39:44] INFO  후킹 세션 종료 (요청)
 스크립트                       관찰   판정 메시지                                                                                             파일
 crypto_params_android          25건   -                                                                                                       1
 custom_demo                    10건   STORAGE-01: review 사용자 스크립트 관측: 민감 키 auth_token 저장 호출 → 저장 값 암호화 여부 수동 확인   1
 hook_detection_probe_android   0건    -                                                                                                       0
 storage_writes_android         28건   -                                                                                                       3
 …
증적: /tmp/xraygun-demo-android/evidence/hooks/hk-20261113-143939-4242

$ xraygun hooks status
상태 부착됨 (Demo App pid 4242 (attach)) / 기기 demo Android 14 / frida 호스트 17.26.2 기기 17.26.2 (일치) / 스크립트 32 (로드됨 31) / 관찰 271건 / 우회 없음
세션 hk-20261113-143952-4242 / 복원 hk-20261113-143939-4242 (66건) / 재부착 0회 / 시각 차이 0ms
 이름                           출처       모드     상태     이벤트   오류   항목
 accessibility_android          내장       관측     로드됨   2        0      PLATFORM-16, PLATFORM-15
 crypto_params_android          내장       관측     로드됨   31       0      CRYPTO-01, CRYPTO-02, CRYPTO-03, CRYPTO-04, CRYPTO-08, STORAGE-04, CRYPTO-12
 custom_demo                    프로젝트   사용자   로드됨   13       0      STORAGE-01
 …

$ xraygun hooks events --script storage_writes_android --kind evidence --limit 2
[14:39:52] storage_writes_android 증적 android.app.SharedPreferencesImpl$EditorImpl.putString(user_pw, <masked:9>) [prefs-write, plaintext, plaintext-sensitive] → STORAGE-01 x4
[14:39:52] storage_writes_android 증적 android.app.SharedPreferencesImpl$EditorImpl.putString(auth_token, <masked:28>) [prefs-write, plaintext, plaintext-sensitive] → STORAGE-01 x4
후킹 이벤트 2건 (last_seq 130)

$ xraygun hooks pin 119 --item STORAGE-01 --note "로그인 직후 토큰 저장"
증적 지정: hk-20261113-143952-4242:119 → STORAGE-01 ([custom_demo] android.app.SharedPreferencesImpl$EditorImpl.putString(auth_token) ×4)
$ xraygun hooks restart
후킹 세션 재시작: 새 세션 hk-20261113-144107-4242 (이전 관측 버퍼 초기화, 증적은 hooks/hk-20261113-143952-4242/ 에 보존)
$ xraygun hooks import hk-20261113-143952-4242
후킹 관측 병합: 세션 hk-20261113-143952-4242, 이벤트 182건 → 현재 세션 hk-20261113-144107-4242
```

- `hooks run` 은 서버 없이 `hooks.builtin: auto` 선택(체크리스트 `hook.*` 스펙 기준, `내장 스크립트 자동 선택 N개`)과 `autorun` 프로젝트 스크립트(`--script REF` 로 추가)를
  적용해 `--duration`(기본 30초) 동안 관찰한 뒤 스크립트별 `관찰 · 판정 메시지 · 파일` 표와 증적 디렉터리를 출력한다 (부착 실패·적용 거부 시 종료 코드 1). 서버 실행 중에는
  같은 기기에 두 번 부착하지 않도록 `hooks status/attach` 를 쓴다. Ctrl-C(종료 코드 130)·SIGTERM(143)으로 중단하면 spawn 으로 일시 정지된
  앱을 재개하고 스크립트를 해제한 뒤 표 없이 끝난다.
- `hooks status` 의 첫 줄은 `상태 {상태} ({상세}) / 기기 … / frida 호스트 … 기기 … (일치|불일치|미확인) / 스크립트 N (로드됨 M) / 관찰 K건 / 우회 {이름|없음}`,
  둘째 줄은 세션 id·복원 세션·재부착 횟수·기기 시각 차이다. 상태 값: `미부착`(idle) · `연결 중` · `앱 대기`(앱 미실행 또는 지정 프로세스 미실행, 3초 주기 재확인) · `기동 후 부착 중`(spawn) ·
  `부착됨` · `분리됨`(재부착 대기; frida-server 대기의 30초 주기 자동 재접속 포함) · `오류`(진단 문구, docs/HOOKS.md 19절).
- `hooks load NAME` 은 이미 적용된 스크립트를 재적용하고(`스크립트 재적용: … (관측 버퍼 유지)`), `mode: technique` 스크립트는
  `우회 스크립트 적용 → 관련 항목(NETWORK-06, RESILIENCE-01/02/18, AUTH-04) 판정 보류` 를 출력한다. 마지막에 적용된 것이 아닌 관측 스크립트의 해제·재적용은
  `관측 스크립트 해제·재적용은 세션 재시작으로 수행 → xraygun hooks restart` (409) 로 거부된다. `--param K=V` 값은 JSON 으로 해석된다. `mode: probe` 스크립트의
  `hooks load` 는 `hooks probe` 와 같은 확인 질의를 거친다 (`--yes` 로 생략, 비대화식 stdin 은 취소; 질의는 stderr 로 나가 `--json` 출력을 더럽히지 않음).
  `hooks unload` 로 내린 스크립트는 명시적 `hooks load`·`hooks restart` 전까지 재부착·자동 적용에서 제외된다(`ensure_loaded` 결과 `unloaded`, 해당 행 증적 줄
  `[{name}] 수동 해제됨 (xraygun hooks load {name})`).
- `hooks lint` 의 기본 대상은 프로젝트 `hooks/` 의 활성 스크립트뿐이다(`--demo` 는 시연 프로젝트의 `custom_demo.js`). 내장 카탈로그(59개)는 패키지 시험에서
  검증되므로 `--builtin` 으로만 포함하며, 파일·`--builtin`·`--json` 을 지정하지 않은 검사는 끝 줄 `내장 스크립트 59개는 검사 대상 아님 → 포함 검사: xraygun hooks lint --builtin`
  로 범위를 알린다. 구문 검사용 `frida.attach(0)` 세션은 검사가 끝나면 닫힌다.
- `hooks probe` 는 `프로브 스크립트는 런타임 보호가 있는 앱을 종료시킬 수 있음 → 관측 완료 후 실행 (계속: y)` 확인 뒤 RESILIENCE-10 프로브를 적용한다.
- `hooks events` 의 한 줄 형식은 `[hh:mm:ss] {스크립트} {종류} {API}({인자}) [{태그}] → {항목} xN` 이며 `--follow` 는 WS `hook_events` 를 실시간 출력한다.
- `hooks pin/unpin` 의 SEQ 는 이벤트의 `seq`(`hooks events --json`)이며 세션을 재시작한 뒤에는 `--session` 으로 이전 세션을 지정한다 (없으면 404 `알 수 없는 증적 참조`).

### 5.14 flows — 프록시 트래픽

```bash
xraygun flows import FILE ... [-p FILE | --demo | --server URL] [--kind har|burp_xml|burp_log|caido_json|caido_csv|mitm] [--responses FILE] [--session ID] [--force] [--json]  # --force: 이미 가져온(sha256 동일) 파일 재가져오기
xraygun flows list [--session ID|unsessioned] [--host 글롭] [--kind http|websocket|tls_failed|tls_ok|tcp] [--tag T] [--attr-min F] [--since ISO|epoch] [--until ISO|epoch] [--q TEXT] [--limit N] [--json]  # 시각 형식 오류는 요청 전 거부
xraygun flows show ID [--body] [--json]                        # --body: 마스킹된 전체 본문 포함 (body=full)
xraygun flows stats [--session ID] [--json]
xraygun flows hosts [--session ID] [--json]
xraygun flows watch [--session ID] [--timeout SEC]             # WS flows 이벤트를 한 줄씩
xraygun flows session start [--ca-trust auto|system|user|none|unknown] [--transport usb|wifi|wireguard|manual] [--tls-floor-lowered] [--tweak ssl-kill-switch|trust-user-certs-module|TEXT ...] [--name TEXT] [--note TEXT]
xraygun flows session stop [ID] | update [ID] [start 와 같은 옵션] [--retag] | resume ID | status  # --retag: --ca-trust 변경 시 다른 신뢰 상태로 수락된 플로우도 재지정 (update 전용)
xraygun flows mark consent|phase [--label TEXT] [--at ISO]
xraygun flows pin FLOW_ID --item ID [--note TEXT] | unpin FLOW_ID --item ID
```

```
$ xraygun flows import --demo android tests/fixtures/flows/sample.har tests/fixtures/flows/burp_items.xml
tests/fixtures/flows/sample.har: 4건 수락, 중복 0, 거부 0 (HAR 1.2)
  - 세션 미지정 → 시각 기준 배정 0건, 활성 세션 - 배정 0건, 세션 없음 4건
tests/fixtures/flows/burp_items.xml: 1건 수락, 중복 0, 거부 0 (Burp 저장 항목 XML)
가져오기 완료: 파일 2개, 플로우 5건

$ xraygun flows session status
활성 캡처 세션: cap-demo (앱 com.example.demoapp, 기기 demo, CA 신뢰 시스템 저장소, 전송 USB(adb reverse), 변경 없음)
 ID         이름                                                     시작             종료      CA 신뢰         플로우   TLS 실패   변경   마커   자동
 cap-demo   시뮬레이션 캡처 (시스템 저장소 CA, TLS 최소 버전 하향)   11-13 13:51:57   진행 중   시스템 저장소   30       5          -      -      아니오

$ xraygun flows list --limit 4
 시각       종류       메서드   호스트                경로   상태   TLS       귀속   플래그             세션
 13:51:57   TCP        -        telemetry.demo.test   -      -      -         높음   cleartext          cap-demo
 13:51:57   TLS 협상   -        legacy.demo.test      -      -      TLSv1     높음   tls_legacy         cap-demo
 13:51:57   TLS 실패   -        pinned.demo.test      -      실패   TLSv1.3   높음   handshake_failed   cap-demo
 13:51:50   HTTP       POST     api.demo.test         /v1/login   200   TLSv1.3   높음   pii, cookie_insecure   cap-demo
플로우 4/30건 표시 (필터 적용)

$ xraygun flows hosts
 호스트                              분류        플로우   복호화   TLS 실패   평문   민감   처음       마지막
 api.demo.test                       1차         15       14       0          0      3      13:42:04   13:51:57
 pinned.demo.test                    1차         5        0        5          0      0      13:43:35   13:51:57
 app-measurement.com                 제3자 SDK   1        1        0          0      1      13:42:39   13:42:39
 connectivitycheck.gstatic.com       OS          1        1        0          0      0      13:42:53   13:42:53

$ xraygun flows session stop
캡처 세션 종료: cap-demo (플로우 30건, TLS 실패 5건) → flow.* 최종 평가 (flow-end)
$ xraygun flows session start --ca-trust none --name "1단계 CA 미설치"
캡처 세션 시작: cap-20261113-140102 (앱 com.example.bank, 기기 R3CT10ABCDE, CA 신뢰 미설치, 전송 USB(adb reverse), 변경 없음)
1) CA 미설치 상태로 캡처 → NETWORK-04
2) 사용자 저장소 설치 후 캡처 → NETWORK-05(Android)
3) 시스템 저장소·전체 신뢰 설치 후 캡처 → NETWORK-06
4) 피닝 우회 스크립트 적용 후 캡처 → 판정 보류 상태에서 트래픽 분석(flow.sensitive/flow.session)
$ xraygun flows mark consent --label 동의화면
세션 마커 기록: consent 동의화면 (2026-11-13T13:52:15+00:00) → 세션 cap-20261113-140102
$ xraygun flows pin f-0217d9ea2b87 --item AUTH-02 --note "토큰 전달 요청"
증적 지정: f-0217d9ea2b87 → AUTH-02 (tcp telemetry.demo.test:8081)
```

- 가져오기 형식(`--kind` 생략 시 확장자·내용으로 판별): `har`(HAR 1.2, mitmproxy `hardump`·Chrome·Firefox·Fiddler·Slack 변형, `traffic.import_max_mb` 상한),
  `burp_xml`(Burp Suite Proxy history 의 **Save items** XML — Burp 의 1차 경로; base64/CDATA, `<!ENTITY`/`SYSTEM` 선언이 있으면 `Burp XML: 엔티티 선언 포함 → 가져오기 거부`),
  `burp_log`(Burp 프로젝트 로깅 텍스트 — **실험 기능**: 형식 추정 해석, 응답 파일은 `--responses` 로 순서 기반 매칭, 결과에 `Burp 로그 형식 추정 해석 → 응답 매칭은 순서 기반,
  실측 샘플로 검증 필요` 표기), `caido_json`/`caido_csv`(Caido 내보내기), `mitm`(mitmproxy 플로우 파일; 서버 프로세스에 mitmproxy 가 없으면
  `.mitm 가져오기는 mitmproxy 패키지 필요 (Python 3.12 이상, pip install 'xraygun[traffic]') → 3.10/3.11 은 별도 환경(pipx install --python 3.12 mitmproxy)의
  mitmdump -nr 재생 또는 HAR 로 내보내기` — 재생 명령은 `mitmdump -nr saved.mitm -s <애드온>`(실행 중인 서버로 전송), HAR 는 mitmproxy `hardump`). `-p/--demo` 는
  서버 없이 프로젝트 저장소에 직접 쓰고(같은 증적 디렉터리의 서버가 실행 중이면 거부, 열린 캡처 세션은 닫지 않고 다음 `serve` 시작이 `server-stop` 으로 정리,
  `imports.json` 은 저장할 때 디스크의 기록과 병합), `--server` 는 `POST /api/flows/import`(경로는 `traffic.import_dirs`·프로젝트·증적 디렉터리 안이어야 함)로 보낸다.
  세션을 지정하지 않으면 플로우 시각이 포함되는 세션 → 활성 세션 → 세션 없음 순으로 배정한다. `traffic.watch_dir` 에 둔 파일은 3초 정지 뒤 자동으로 같은 경로를
  거친다 (`imports.json` 으로 재가져오기 방지, Burp 로그·커지는 `.mitm` 은 바이트 오프셋 이어 읽기; mitmproxy `hardump` HAR 는 mitmdump 종료 시점에 생긴다).
- 캡처 세션: 한 번에 하나만 활성. `--ca-trust auto` 는 Android 프로젝트(`-p FILE` 또는 현재 디렉터리의 `xraygun.yaml`)에서 `xraygun ca check` 를 실행해
  결정하며(`traffic.ca_file` 필요, iOS 는
  `iOS 는 --ca-trust auto 미지원 → …` 로 거부), `start` 는 자동 시작 세션을 교체하고(`자동 시작 세션 {id} 종료 후 교체`) 운영자 세션이 활성이면 409
  `진행 중인 캡처 세션 {id} → 먼저 종료`. `stop` 은 `flow.*` 스펙 전체를 `flow-end` 로 최종 평가하고, `resume ID` 는 종료된 세션을 다시 연다(ID 를 생략하면 `resume 은 id 필요 → xraygun flows session
  resume {최근 종료 세션 id} (종료 세션: …)` 로 실제 id 를 안내). `--tls-floor-lowered` 는
  mitmdump 를 `--set tls_version_client_min=TLS1` 로 띄운 단계(NETWORK-03 `flow.tls`), `--tweak` 은 SSL Kill Switch 등 기기 전역 신뢰 변경(복호화 플로우를 피닝
  근거에서 제외)을 기록한다. `mark consent` 는 동의 화면 시각(PRIVACY `flow.hosts` 의 동의 전 접속 판정), `mark phase` 는 임의 단계 표시다.
- 플로우 id 는 `f-<12자>`, 세션 id 는 `cap-<YYYYmmdd-HHMMSS>`(시뮬레이션 `cap-demo`). `flows show --body` 는 디스크의 마스킹된 전체 본문(`flows/bodies/`)까지 보여 준다.
  `flows list --session unsessioned` 는 세션 밖 플로우만 고른다 (`traffic.auto_session: false` 일 때 생김).
- 앱 귀속 근거: 점수 사다리(세션·리스너·호스트 분류·UA·SNI·전면 앱) 위에 연결 단위 근거 3종이 귀속 수준을 올림 (낮추지 않음, 세션 밖 플로우는 `weak` 상한).
  근거는 플로우 `attribution.methods` 와 근거 객체로 남고 대시보드 플로우 상세 `귀속` 절의 `근거` 줄과 근거별 줄(`소켓 소유자 UID`·`WireGuard 앱별 터널`·
  `후킹 접속 조인`), `xraygun flows show ID --json`, `플로우 JSON 복사` 에서 확인.
  - 소켓 소유자 UID(`uid:<패키지>` → `exact`, `uid_shared:<uid>` → `strong`, `uid_other:<패키지 또는 uid>` → 근거만): Android, `traffic.uid_lookup: true`(기본),
    클라이언트 주소가 루프백이 아닌 실시간 플로우. 애드온이 보낸 클라이언트 소스 포트(`client.port`)와 기기 `/proc/net/tcp`·`tcp6` 행을 로컬 포트·로컬 주소·리스너
    포트·관측 시각(플로우 시작 −5초부터 끝 +60초)으로 맞추고 UID 는 `pm list packages -U`(구 버전은 `dumpsys package` 의 `appId=`)로 패키지에 대응
    (Burp·Caido 전송 확장의 플로우는 클라이언트 소스 포트가 없어 미적용).
    Android 10 이상은 셸 권한으로 `/proc/net/tcp` 를 읽지 못하는 빌드가 많아 `adb root` 또는 `su` 로 다시 시도하고, 둘 다 없으면
    `/proc/net/tcp 읽기 권한 없음, 루트 셸(adb root 또는 su) 없음 → 소켓 소유자 UID 귀속 미적용` 경고 후 30초 뒤 재시도. UID 의 패키지 표를 얻지 못하는
    동안(`pm`·`dumpsys` 무응답)은 소유자 판단 보류(근거 없음) 후 5초 간격 재조회.
    관측 창 안에 같은 포트의 다른 소켓(inode·uid 상이)이 함께 보이면(포트 재사용) 플로우가 열려 있던 동안의 관측만 쓰고, 그것도 없거나 엇갈리면 판단하지 않음.
    표에 없는 앱 UID(재설치로 바뀐 대상 앱 등)는 그 UID 로 패키지 표를 즉시 다시 읽고(UID 별 1회, 30초 간격 제한 없음) 그 뒤에도 없을 때만
    `uid_other:<uid>`(근거만, `소켓 소유자 UID 미확인: 클라이언트 포트 {port} 소유 uid {uid} (설치 패키지 표에 없음) → 대상 앱 근거 아님, 귀속 수준 유지 (근거만 기록)`).
    SDK 샌드박스 UID(appId 20000–29999, Android 13 이상 SDK 런타임: 앱이 불러온 SDK 를 별도 프로세스로 실행)는 소유 앱 UID(UID − 10000)의 패키지로
    판정하고(대상 앱이면 `exact`, 표에 없는 소유 앱 UID 는 위와 같은 즉시 재조회), 근거 객체에 `owner_uid`·`reason`(`SDK 샌드박스 프로세스 (소유 앱 uid N)`)을
    남긴다. 격리 프로세스 UID(appId 99000–99999, 앱 zygote 격리 90000–98999)는 기동마다 임의 배정이라 소유 앱을 알 수 없어 재조회 없이
    `uid_other:<uid>` 근거와 `reason`(`격리 프로세스 uid (소유 앱 정보 없음, 판별 불가)`)만 남긴다. 대시보드 근거 줄은 사유를 판단 앞에 표시.
    패키지 표는 다시 읽을 때 사용자별로 교체(삭제·재설치로 사라진 UID 제거)하고 조회가 이어지면 300초마다 갱신. 소켓 표와 같은 명령으로 읽은
    `/proc/sys/kernel/random/boot_id` 가 바뀌거나 재연결 뒤 읽을 수 없으면 이전 연결의 조회 대기 플로우를 먼저 정리하고 UID 표·소켓 관측 초기화
    (`기기 식별 값(boot_id) 변경 감지 (다른 기기 연결 또는 재부팅) → 소켓 소유자 UID 표·소켓 관측 초기화, 조회 대기 플로우 {n}건 해제`,
    재연결 뒤 확인 불가는 `기기 식별 값(boot_id) 재연결 후 확인 불가 → …`). 관측 시각은 소켓 표를 읽은 직후 시각.
  - WireGuard 앱별 터널(`wireguard:<피어>` → `exact`, `wireguard_shared:<피어>`·`wireguard_other:<피어>` → 근거만): `transport: wireguard` 와
    `traffic.wireguard_apps` 에 대상 앱 하나만 선언, 플로우 클라이언트 주소 = `traffic.wireguard_peer`, Android 대상만. 시작 로그
    `WireGuard 앱별 터널 귀속: 피어 {peer}, 포함 앱 {apps} → {결과}`. 선언은 운영자 설정이므로 소켓 소유자 조회가 가능한 기기에서는 조회 결과가 나올 때까지
    상향을 보류하고, 측정한 소유자가 다른 앱·표에 없는 UID 면 근거만 기록 (`WireGuard 선언과 소켓 소유자 불일치: 터널 클라이언트 포트 {port} 소유 uid {uid} ({pkg})
    → WireGuard 선언 귀속 상향 미적용 (WireGuard 앱 Included Applications 설정 확인)`). iOS WireGuard 앱은 앱별 터널이 없어 모든 앱이 같은 피어로 오므로
    iOS 대상에서는 선언 무시 (`iOS WireGuard 앱은 앱별 터널(Included Applications) 미지원 → traffic.wireguard_apps 미적용, 터널 플로우 귀속 상향 없음`,
    `attribution_sources.wireguard.state` = `unsupported`).
  - 후킹 접속 조인(`hook_connect` → `strong`): `network_apis_android`·`network_apis_ios` 의 `url`·`connect` 관측(호스트·포트·기기 시각, `skew_ms` 보정)과
    플로우의 호스트·포트가 ±2초 안에서 일치. 서버 IP 비교는 후킹 기록과 플로우 중 한쪽에 호스트 이름이 없을 때만 (둘 다 이름이 있으면 이름 일치 필수: 같은 CDN·
    공유 호스팅 주소의 다른 호스트 제외). 연결 단위 로컬 포트가 없어 `strong` 상한. 소켓 소유자가 다른 앱·알 수 없는 UID 이거나 WireGuard 포함 앱에
    대상 앱이 없으면 근거만 기록, 소켓 소유자 조회 대기 중(최대 15초)에는 상향 보류. 후킹 관측은 `serve`·`start` 에서 후킹 서비스 메모리 버퍼를 0.5초마다
    읽어 같은 API·인자의 반복 관측(버퍼 병합)도 발생 시각마다 조인.
  - 보류 상향 적용: 조회 대기 만료(3회·15초)·대기 상한(2,000건) 밀려남·서버 종료 때 보류한 WireGuard·후킹 상향을 적용·기록하고, 강제 종료로 근거만 남은
    플로우는 다음 시작 때 기록된 근거로 다시 계산 (현재 설정의 새 근거는 붙이지 않음).
  - 상태: `GET /api/snapshot` 의 `traffic.attribution_sources`(`uid_lookup`·`wireguard`·`hook_join` 별 상태·적용 건수). 늦게 도착한 근거로 `traffic.min_attribution`
    을 넘어선 플로우는 `flow.*` 재평가 대상. 늦은 상향은 저장소(`GET /api/flows`, `flows list`·`flows show`, 대시보드 플로우 상세)에 반영되고 이미 받은
    실시간 행(대시보드 플로우 표, TUI 트래픽 패널, `flows watch`)은 수집 시 수준을 유지 (대시보드 새로 고침·`더 보기` 조회 뒤 갱신).

### 5.15 proxy — 기기 프록시 설정 (Android adb; iOS 는 안내)

```bash
xraygun proxy status [-p FILE | --demo] [--json]               # 전역 프록시·adb reverse·네트워크별 프록시·도달성 프로브·기기 시각 차이
xraygun proxy set [HOST:PORT] [--usb [PORT]] [-p FILE]         # 전역 프록시 설정 (+ adb reverse) → 재확인 → 프로브; Ctrl-C 시 자동 해제
xraygun proxy clear [-p FILE]                                  # http_proxy=:0 → 키 삭제 → 도구가 등록한 adb reverse 제거
xraygun proxy probe [--host H] [--port P] [-p FILE]            # 기기 셸 nc -w 3 HTTP/1.0 프로브
xraygun proxy restore [-p FILE]                                # evidence_dir/flows/device_state.json 기준 복구
xraygun proxy addon-path [--phase capture|tls-floor] [--listen-host HOST] [-p FILE]  # proxy_addon.py 절대 경로 + mitmdump 명령줄
xraygun proxy guide [--ios] [--tool mitmproxy|burp|caido] [-p FILE]                 # 전송·CA·신뢰 사다리 안내, 호스트 LAN 주소
```

```
$ xraygun proxy addon-path -p xraygun.yaml --phase tls-floor
애드온 경로: /opt/x-raygun/xraygun/proxy_addon.py
mitmdump 명령: mitmdump --listen-host 127.0.0.1 --listen-port 8080 -s /opt/x-raygun/xraygun/proxy_addon.py --set xraygun_url=http://127.0.0.1:8765/api/flows
--set xraygun_session=auto --set tls_version_client_min=TLS1
수집 토큰은 명령줄 대신 mitmdump 를 실행할 셸의 환경 변수 XRAYGUN_INGEST_TOKEN 으로 전달 (명령줄 값은 프로세스 목록에 노출)
  Linux/macOS: export XRAYGUN_INGEST_TOKEN='<traffic.ingest_token>' / Windows cmd: set XRAYGUN_INGEST_TOKEN=<traffic.ingest_token> / PowerShell: $env:XRAYGUN_INGEST_TOKEN='<traffic.ingest_token>'
TLS 하향 단계: 캡처 세션에 --tls-floor-lowered 지정 (xraygun flows session start --tls-floor-lowered) → NETWORK-03 flow.tls 평가

$ xraygun proxy status --demo
기기 프록시 상태 (demo(시뮬레이션))
전역 HTTP 프록시 설정: 192.168.0.10:8080 (settings global http_proxy)
adb reverse 항목 없음
네트워크별 프록시(Wi-Fi 설정): wlan0 192.168.0.10:8080
프록시 도달성 확인: 기기 → 192.168.0.10:8080 HTTP 응답 수신 (mitmproxy 12.3.1)

$ xraygun proxy guide --demo
Android 전송: USB → xraygun proxy set --usb 8080 (adb reverse tcp:8080 + 기기 프록시 127.0.0.1:8080, 리스너 127.0.0.1:8080)
Android 전송: Wi-Fi → xraygun proxy set <호스트 LAN 주소>:8080 (리스너를 LAN 주소에 바인드, 클라이언트 격리 확인)
Android 전송: 비프록시 인식 트래픽 → mitmproxy WireGuard 모드(traffic.transport: wireguard) 또는 Burp/Caido invisible proxying
프록시 CA 확인: xraygun ca check [--file CA] → ca push (사용자 저장소 설치 파일) → ca install --dry-run → --confirm (tmpfs, 재부팅 시 소멸)
도달성: xraygun proxy probe (기기 셸 nc -w 3 HTTP/1.0 프로브)
신뢰 사다리: 1) CA 미설치 캡처 → NETWORK-04, 2) 사용자 저장소 → NETWORK-05, 3) 시스템 저장소 → NETWORK-06, 4) 우회 스크립트 적용 → 판정 보류
캡처 세션: xraygun flows session start --ca-trust auto|system|user|none (단계마다 세션 1개) → 종료 시 flow.* 최종 평가
CA 내려받기 주소: http://mitm.it (기기 브라우저, 프록시 경유)
호스트 LAN 주소: 192.0.2.2 (Wi-Fi 전송 시 proxy_listen·기기 프록시 호스트로 사용)
```

mitmproxy 실시간 전송 (프로젝트 venv 밖의 `mitmdump`; 두 번째 터미널):

```bash
export XRAYGUN_INGEST_TOKEN='<16자 이상 토큰>'           # traffic.ingest_token 과 같은 값 (명령줄에 값을 적지 않음)
mitmdump -s "$(xraygun proxy addon-path -p xraygun.yaml --json | python -c 'import json,sys; print(json.load(sys.stdin)["addon_path"])')" \
  --set xraygun_url=http://127.0.0.1:8765/api/flows --set xraygun_session=auto -w capture.mitm        # 캡처 단계
mitmdump ... --set tls_version_client_min=TLS1                                                         # TLS 하한 하향 단계 (NETWORK-03)
mitmdump -nr capture.mitm -s xraygun/proxy_addon.py --set xraygun_url=http://127.0.0.1:8765/api/flows   # 저장 파일 재생 (HAR 도 자동 감지)
python -m xraygun.proxy_addon --selftest                                                                # mitmproxy 설치 환경에서 애드온 자체 시험
```

| 애드온 옵션 (`--set`) | 기본값 | 의미 |
|---|---|---|
| `xraygun_url` | `http://127.0.0.1:8765/api/flows` | 수신 주소 |
| `xraygun_token` | 비움 | Bearer 토큰. 비우면 환경 변수 `XRAYGUN_INGEST_TOKEN` (프로세스 목록 노출 방지). 줄바꿈·제어 문자·Latin-1 밖 문자는 설정 오류 (`xraygun_token 값 (N자, M번째 문자 U+XXXX) → 줄바꿈·제어 문자 없는 Latin-1 문자열 필요`, 값 미기록), 환경 변수 값이 그러면 시작 경고 후 전송 배치를 실패로 계수 (전송 스레드 유지) |
| `xraygun_session` | `auto` | 캡처 세션 id (`auto` 는 서버의 활성 세션) |
| `xraygun_body_limit` | `262144` | 전송하는 본문 바이트 상한 (전체 본문의 크기·sha256 은 항상 전송) |
| `xraygun_mask_headers` | `true` | 자격증명 헤더 마스킹 (Authorization 스킴 유지, Cookie 값만, Set-Cookie 속성 유지) |
| `xraygun_mask_mode` | `full` | `full` 은 JWT 전체 마스킹, `partial` 은 헤더·클레임 유지·서명만 마스킹 (`traffic.mask_mode` 와 맞춤) |
| `xraygun_batch_size` / `xraygun_batch_ms` / `xraygun_queue` | `20` / `200` / `10000` | 배치 크기·간격·대기열 상한. 413/429 응답은 배치 절반 분할, 그 밖의 서버 오류는 배치당 3회 시도. 수집 서버 연결 실패(`xraygun serve` 미실행·재시작)는 실패로 세지 않고 이벤트를 보존 대기열(`xraygun_queue` 건·128 MiB, 전송 큐와 합산)에 두었다가 1→2→5→10→30초 간격으로 재시도하며(새 배치가 오면 마지막 시도 2초 뒤 즉시 재시도) 재연결 시 순서대로 전송한다 (`held` 계수, 경고 `수집 서버 연결 실패(…) → 대기열 보존 N건, 재연결 시 전송 …`); 상한 초과분만 폐기 |
| `xraygun_events` | `response,error,websocket_message,tls_failed_client,tls_established_client,tcp_end,tcp_error` | 전송할 이벤트 |
| `xraygun_insecure_env_proxy` | `false` | true 면 호스트의 `HTTPS_PROXY` 환경 변수를 전송에 사용 (기본은 무시) |

- 애드온은 원문에서 JWT 정보(alg·exp·iat 등)와 토큰 쿼리 키를 먼저 추출해 `derived` 블록에 담은 뒤 마스킹하고(derive-then-mask), 서버가 다시 마스킹·마커 비교·분류·귀속을
  수행한다. `tls_failed_client` 이벤트(SNI + 오류 문구 `The client does not trust the proxy's certificate for …`)가 피닝·CA 미신뢰 증적이 되고, `tls_established_client`
  는 협상 TLS 버전·암호군(NETWORK-03), `tcp_end`/`tcp_error` 는 비HTTP TCP 플로우(내용 없이 메시지·바이트 수)를 전한다. 종료 시 보존 이벤트를 마지막으로 재전송한 뒤 `xraygun 전송 종료: 전송 n건, 실패 n건, 폐기 n건,
  서버 거부 n건[, 미전송 n건 (수집 서버 미연결 또는 종료 대기 10초 초과 → mitmdump -w 저장 파일을 xraygun flows import 로 가져오기)]` 을 stderr 에 남긴다.
- Burp Suite: Proxy > HTTP history 에서 항목 선택 → Save items (base64 권장) → `xraygun flows import <파일>.xml` 또는 `traffic.watch_dir` 에 저장. 프로젝트 로깅
  텍스트(`burp_log`)는 실험 기능이다. Caido: 내보내기(JSON 또는 CSV) → `xraygun flows import`. 두 도구의 실시간 전송은 저장소 `contrib/` 의 Burp 전송 확장과
  Caido 전달 플러그인이 애드온과 같은 `xraygun.flow/1` 계약으로 `POST /api/flows` 에 보낸다 (5.17절).
- `proxy set` 은 첫 기기 쓰기 전에 이전 값을 `device_state.json` 에 기록하므로 중단돼도 `proxy restore` 로 되돌릴 수 있다. 프로브 결과: HTTP 응답 수신 → 정상,
  `Connection refused` → `프록시 도달 실패: 연결 거부 → 리스너 바인딩 주소·포트 확인`, 시간 초과 → `… → Wi-Fi 클라이언트 격리 또는 방화벽 확인, USB(adb reverse) 전환 권고`,
  mitmproxy 502 `Request destination unknown` → DNAT 대상이 regular 모드 (WireGuard 모드 또는 invisible proxying 필요). 전역 프록시 호스트는 영숫자·`-`·`.` 만 허용
  (IPv6 리터럴 불가).
- iOS 프로젝트에서 `proxy set/clear/probe/restore` 는 `iOS 는 CLI 설정 미지원 → xraygun proxy guide --ios 로 수동 절차 확인` 으로 거부되고 `proxy status`·`proxy guide` 는
  3.2절의 수동 절차를 출력한다.

### 5.16 ca — 프록시 CA 식별·신뢰 확인·전송·시스템 저장소 주입 (Android; iOS 는 안내·SSH·로컬 사본 신뢰 저장소 확인)

```bash
xraygun ca hash FILE [--json]                                  # subject_hash_old, SHA-256 지문, 주체·발급자·유효기간, CA:TRUE (PEM/DER)
xraygun ca check [--file FILE] [-p FILE | --demo] [--json]     # 저장소별 설치 상태 (APEX/system/user/removed, zygote 네임스페이스), targetSdk 영향 → ca_trust
xraygun ca check --ssh [USER@]HOST[:PORT] [--ssh-key PATH] [--ssh-user USER] [--file FILE] [-p FILE] [--yes] [--json]  # iOS(탈옥): SSH 로 TrustStore.sqlite3 사본 확인 → 등록·전체 신뢰 → ca_trust
xraygun ca check --db FILE [--file FILE] [-p FILE | --demo ios] [--yes] [--json]  # iOS: 백업·파일 시스템 덤프에서 꺼낸 TrustStore.sqlite3 로컬 사본으로 같은 판정 (SSH 불필요)
xraygun ca push [--file FILE] [-p FILE]                        # <hash>.0 → /data/local/tmp/, <tool>-ca.cer(DER) → /sdcard/Download/
xraygun ca install [--file FILE] --dry-run [-p FILE]           # 스크립트·전제 조건·롤백·영속성 경고 출력, 확인 토큰 발급 (10분 유효)
xraygun ca install [--file FILE] --confirm TOKEN [-p FILE]     # 실행 → zygote 네임스페이스 검증 → 증적 기록 → 활성 세션 ca_trust=system
xraygun ca uninstall [-p FILE]                                 # umount -l (셸·zygote·앱 네임스페이스) 반복, 잔존 시 재부팅 안내
```

```
$ xraygun ca hash ~/.mitmproxy/mitmproxy-ca-cert.pem
프록시 CA 식별: subject_hash_old=c8750f0d, SHA-256=69:73:93:F4:9B:33:6D:7C:6B:0F:D2:21:AF:B1:21:BF:B7:C1:75:89:93:49:29:B1:5B:26:99:15:E6:43:D8:AB
주체 CN=mitmproxy, O=mitmproxy / 발급자 CN=mitmproxy, O=mitmproxy / 유효기간 2026-11-11T03:19:03Z 부터 2036-11-08T03:19:03Z 까지 / CA:TRUE / keyCertSign 있음

$ xraygun ca check --demo
프록시 CA 식별: subject_hash_old=c4aa7c3e, SHA-256=07:4B:2B:DD:…
시스템 CA 저장소 위치: /system/etc/security/cacerts (Android 13 이하)
프록시 CA 신뢰 상태: 시스템 저장소 설치 (/system/etc/security/cacerts), 사용자 저장소 미설치
시스템 CA 주입 검증: zygote 마운트 네임스페이스에서 c4aa7c3e.0 확인
CA 신뢰 판정: ca_trust=system (시스템 저장소) → 캡처 세션 기록 (xraygun flows session update --ca-trust system)

$ xraygun ca install --dry-run --demo
...
사전 조건: 루트 셸 확인 (su -c), SDK 33, zygote pid 300
주입 방식: tmpfs 섀도 마운트 + 마운트 네임스페이스 bind (디스크 /system 미수정)
실행 중 앱 프로세스 2개 네임스페이스 재마운트 대상: 12345 12346
롤백: su -c 'umount -l /apex/com.android.conscrypt/cacerts; umount -l /system/etc/security/cacerts' (셸 네임스페이스)
롤백: zygote·앱 네임스페이스 포함 원복: xraygun ca uninstall 또는 기기 재부팅
시스템 CA 주입(tmpfs)은 재부팅 시 소멸 → 재부팅 후 재실행 필요
/system 파티션 직접 수정은 부트루프 위험으로 미지원 → tmpfs 방식 또는 Magisk/KernelSU 모듈 사용
영구 설치는 Magisk/KernelSU 모듈(APEX 지원 버전) 설치 후 재부팅 → 수동 단계
확인 토큰: bedcf652 (10분 유효) → xraygun ca install --confirm bedcf652
주입 스크립트 (기기에서 su 로 실행 예정, 아직 미실행):
#!/system/bin/sh
...

$ xraygun ca check -p xraygun.yaml --ssh root@192.168.0.20
프록시 CA 식별: SHA-1=99:7C:19:2B:18:A6:A3:C3:2E:75:84:60:C9:6F:29:5E:2C:FB:C8:2F, SHA-256=69:73:93:F4:9B:33:6D:7C:6B:0F:D2:21:AF:B1:21:BF:B7:C1:75:89:93:49:29:B1:5B:26:99:15:E6:43:D8:AB
주체 CN=mitmproxy, O=mitmproxy / 발급자 CN=mitmproxy, O=mitmproxy / 유효기간 2026-11-11T03:19:03Z 부터 2036-11-08T03:19:03Z 까지 / CA:TRUE / keyCertSign 있음
iOS 신뢰 저장소 사본: root@192.168.0.20:22 /private/var/protected/trustd/private/TrustStore.sqlite3 (scp, 16384바이트)
저장소 형식: tsettings(sha256·subj·tset·data·uuid) sha256 키 + uuid 도메인 열 형식, 등록 인증서 1개
프록시 CA 등록: 행 1/1, uuid FFFFEEEE-DDDD-CCCC-BBBB-AAAA0000011A
신뢰 설정: 빈 배열 (제약 없음)
TLS 서버 평가: 빈 배열 → 자체 서명 루트를 모든 정책에 신뢰 (제약 없는 앵커)
iOS 신뢰 상태: 등록·전체 신뢰 → 프록시 CA 로 앱 TLS 가로채기 가능 (NETWORK-06 단계 조건)
CA 신뢰 판정: ca_trust=system (iOS 전체 신뢰) → 캡처 세션 기록 (xraygun flows session update --ca-trust system)
참고: 사본 해석은 Apple trustd 신뢰 설정 평가 규칙 기준, 인증서 신뢰 설정 스위치가 기록하는 값과의 대응은 실기기 미검증
활성 캡처 세션에 ca_trust=system 기록 (iOS 신뢰 저장소 판정, 서버 http://127.0.0.1:8765)
계속 (y/N): y
활성 캡처 세션 갱신: cap-20261118-170102 ca_trust=system
```

- CA 파일 선택 순서: `--file` > `traffic.ca_file` > (`--demo`) 시뮬레이션 CA > mitmproxy 기본 경로(존재하고 `proxy_tool: mitmproxy` 일 때). 없으면
  `프록시 CA 파일 미지정 → --file 로 경로 지정 또는 traffic.ca_file 설정 (…)`. CA 가 아닌 인증서(CA:FALSE, keyCertSign 없음)나 개인키가 포함된 파일은 주입을 거부한다.
- `ca check` 의 `ca_trust` 규칙: 유효 저장소(Android 14 이상은 비어 있지 않은 APEX 디렉터리, 그 외 `/system/etc/security/cacerts`)에 같은 지문의 `<hash>.N` 이 있고
  zygote 네임스페이스가 이를 부정하지 않으면 `system`, 루트 셸로 읽은 `/data/misc/user/<u>/cacerts-added` 에 있으면 `user`, 루트 셸로 사용자 저장소까지 확인했는데
  없으면 `none`, 확인할 수 없으면 `unknown`. 같은 해시의 다른 인증서는 `동일 해시의 다른 인증서 존재 → 프록시 CA 재생성 여부 확인`, 사용자 저장소 상태에는
  `사용자 저장소 CA 는 targetSdk 24 이상 앱에서 기본 미신뢰 (NSC user 앵커 또는 debuggable 빌드에서만 신뢰)` 가 붙는다.
- `ca install` 의 안전장치: `--dry-run` 없이는 실행되지 않고, 토큰은 같은 CA 파일의 지문에 묶여 10분 뒤 만료되며 성공한 주입 뒤 삭제된다(1회용). 거부 사유:
  `확인 토큰 없음 → xraygun ca install --dry-run 으로 발급`, `확인 토큰 불일치 → 최근 --dry-run 출력의 토큰 사용`, `확인 토큰 발급 대상과 다른 CA 파일 → 같은 파일로 --dry-run 재실행`,
  `확인 토큰 만료 (10분 경과) → --dry-run 재실행`, `시스템 CA 주입 사전 조건 미충족: 루트 셸 없음 (su 또는 adb root 필요)`. 실행 출력은
  `evidence_dir/flows/ca_install_<ts>.log` 에, 주입 기록(`hash, sha256, method: tmpfs, time, sdk, device, boot_id`)은 `device_state.json` 에 남고 재부팅이 감지되면
  재실행을 안내한다. 성공 시 서버가 실행 중이면 활성 캡처 세션의 `ca_trust` 를 `system` 으로 갱신하고, 아니면 `활성 세션 갱신 생략 (…) → xraygun flows session update --ca-trust system`.
- 위험 요약 (3.1절): tmpfs 섀도 마운트는 재부팅 시 소멸, 빈 tmpfs 는 기기 전체 TLS 실패를 유발하므로 스크립트가 중간 실패 시 자동 해제, OEM SELinux·`su` 구현에 따라 실패 가능,
  디스크 `/system`·`avbctl`·`remount`·Magisk 모듈 설치·`iptables` 는 도구가 수행하지 않음.
- iOS 프로젝트: `ca check` 는 3.2절의 수동 절차, `--ssh`·`--db` 안내 줄, `신뢰 상태 기록: xraygun flows session update --ca-trust system|none` 을 출력하고
  `push/install/uninstall` 은 거부된다.
- 로컬 사본 판정(`ca check --db FILE`, iOS, 읽기 전용): 백업 추출 도구·파일 시스템 덤프로 꺼낸 `TrustStore.sqlite3`(백업의 해시 파일 이름처럼
  이름은 무관)와 같은 디렉터리의 `<이름>-wal`·`<이름>-journal` 을 임시 디렉터리에 `TrustStore.sqlite3`(+ 접미사)로 복사해 SSH 경로와 같은 규칙으로
  판정한다. 원본은 읽기만 한다 (SQLite 가 여는 파일은 WAL 반영·`-shm` 생성으로 바뀔 수 있어 복사본을 해석, 원본 옆에 파일을 만들지 않음).
  파일별 크기 상한 32MB(SSH 사본과 같음), 정규 파일만 (디렉터리·장치 파일은 `신뢰 저장소 사본 파일 없음: … → …`). 출력의 사본 줄은
  `iOS 신뢰 저장소 사본: 로컬 파일 <경로> (file, N바이트[, WAL 포함])`, 전체 신뢰가 아닐 때의 재확인 안내는 `새 사본으로 xraygun ca check --db 재확인`,
  `--json` 은 `method: file`·`source_path` (`target`·`remote_path` 없음). 기기 연결이 필요 없어 `--demo ios` 에서도 동작한다. Android 프로젝트의
  `--db`(`--db 는 iOS 신뢰 저장소(TrustStore.sqlite3) 사본 전용 → …`)와 `--ssh`·`--db` 동시 지정(`--ssh 와 --db 는 함께 지정 불가 → …`)은 거부된다.
  어느 iOS 버전의 기기 백업에 이 파일이 들어 있는지(iOS 13 이하 키체인 디렉터리 파일, 14 이상 trustd 데이터 볼트 파일)는 실기기 미검증.
- iOS 신뢰 저장소 확인(`ca check --ssh`, 탈옥 기기, 읽기 전용): 시스템 `ssh`·`scp` 로 `/private/var/protected/trustd/private/TrustStore.sqlite3`
  (Apple trustd 의 사용자 신뢰 저장소, iOS 14 계열 이후 위치; rootless 탈옥도 같은 경로)와 `-wal`·`-journal`(정확한 세 이름만, 와일드카드 없음)을
  임시 디렉터리로 복사해 해석한 뒤 지움. 파일별 크기 상한 32MB, 받는 동안 넘으면 전송 중지(원격 `cat` 도 상한까지만 읽어 파일로 기록, 메모리에 모으지 않음).
  없는 부속 파일(WAL 미사용 등)은 정상. 기기에 `scp`·`sftp-server` 가 없거나 로컬 `scp` 가 없으면 `ssh` 원격 `cat` 으로 받고, `scp` 가 주 파일 없음을
  보고하면 원격 `cat` 으로 다시 확인한 뒤 확정. 대상 형식은 `[사용자@]호스트[:포트]`(기본 `root`, 22;
  USB 전송은 `iproxy 2222 22` 후 `--ssh root@127.0.0.1:2222`), 호스트는 프록시 호스트와 같은 규칙(영숫자·`-`·`.`, IPv6 리터럴 불가), 키는
  `--ssh-key` 또는 ssh 설정·`ssh-agent`.
  인증은 공개 키만 쓴다(`BatchMode=yes`, `PreferredAuthentications=publickey`, `PasswordAuthentication=no`; 비밀번호는 묻지도 저장하지도 않는다).
  호스트 키 자동 수락 없음 (명령행 `StrictHostKeyChecking=yes` 가 사용자 ssh 설정의 `accept-new`·`no` 를 덮어씀) → 처음 쓰는 기기는
  `ssh -p 22 root@<기기 IP>` 로 1회 접속해 지문 확인·등록. 연결 10초·명령 60초 제한. 손상·비정상 사본(다른 행의 인증서 구조 오류, 중첩 32단계·값
  10,000개를 넘는 `tset`)은 해당 행만 해석 불가로 처리하고, 해석기 내부 오류는 `신뢰 저장소 사본 해석 실패: 비정상 행 구조 ({오류}) → 사본 손상 가능,
  기기 저장소 확인 또는 인증서 신뢰 설정 화면 수동 확인` (종료 코드 1).
- 판정 규칙(Apple Security 오픈소스 `SecTrustStoreServer.c`·`SecPolicyServer.c`·`SecTrustSettings.h`): 표 `tsettings` 의 키 열(`sha256`, 구형
  `sha1`)이 CA DER 다이제스트와 같거나 `data` 열이 CA DER 과 같은 행을 찾고, `tset`(사용 제약 사전 배열, XML 속성 목록)을 TLS 서버 평가
  (정책 OID `1.2.840.113635.100.1.3`, 이름 `sslServer`) 기준으로 해석한다. 자체 서명 CA 의 빈 배열은 제약 없는 앵커, 사전이 있으면 정책·
  호스트 이름·키 용도 조건이 맞는 첫 사전의 `kSecTrustSettingsResult`(없으면 TrustRoot)가 결과다. 상태와 `ca_trust`: `등록·전체 신뢰` → `system`,
  `등록·전체 신뢰 아님`(Deny·Unspecified·해석 불가) → `none`, `미등록` → `none`, 호스트·키 용도별 조건부 신뢰나 같은 인증서 행(uuid 별 또는 키 열·DER 별) 사이의 불일치 →
  `unknown`(판정 미확정, 기록 질의 없음). iOS 에는 Android 의 사용자 저장소 단계가 없으므로 `user` 는 기록하지 않는다 (NETWORK-05 는 Android 전용).
  같은 주체의 다른 인증서가 등록돼 있으면 `동일 주체의 다른 인증서 등록 (…) → 프록시 CA 재생성 여부 확인` 을 덧붙인다.
- 세션 기록 (`--ssh`·`--db` 공통): 판정이 `system`·`none` 이고 표준 입력이 터미널이면 `활성 캡처 세션에 ca_trust=… 기록 (…)` 확인 질의(`y`)를 거쳐
  `ca install --confirm` 과 같은 경로(`POST /api/flows/session` `update`, `ca_hash`·`ca_fingerprint` 포함, 서버 주소는 `server.host`·`server.port`,
  IPv6 는 대괄호 표기)로 기록한다. 거절하면 `세션 기록 생략 → xraygun flows session update --ca-trust …`, 파이프·스크립트 실행이면
  `세션 기록 생략 (비대화형 입력, 확인 질의 불가) → --yes 로 재실행 또는 xraygun flows session update --ca-trust …`, 서버가 없으면
  `활성 세션 갱신 생략 (…) → …` 를 출력하고 종료 코드는 0 이다. `--yes` 는 확인 질의 없이 바로 기록한다 (비대화형 실행용; 판정 미확정
  `unknown` 이면 기록하지 않음, `--ssh`·`--db` 없이 쓰면 `--yes 는 iOS 신뢰 저장소 판정(--ssh·--db)의 세션 기록 전용 (…)` 오류).
  `--json` 은 판정 문서(`state`, `detail`, `ca_trust`, `matches`, `store`, `transfer`, `target`(SSH)·`source_path`(로컬 사본), `identity`(SHA-1 포함),
  `record_command`, `lines`)를 출력하고 질의하지 않으며, `--yes` 를 함께 주면 기록 결과 `recorded {ok, session, ca_trust, server, error}` 를 덧붙인다.
- 실패 진단(종료 코드 1): `SSH 연결 거부`·`SSH 연결 시간 초과`·`SSH 대상 도달 불가`·`SSH 호스트 이름 해석 실패`·`SSH 키 인증 실패`·`SSH 호스트 키
  미등록`·`SSH 호스트 키 변경 감지`·`SSH 명령 시간 초과`, `기기에 신뢰 저장소 파일 없음 (…)`(iOS 14 미만 기기는 다른 위치, 실기기 미검증),
  `기기 파일 읽기 거부 (…)`(root 계정으로 재시도, 데이터 볼트 보호로 계속 거부되면 화면 확인 후 수동 기록), `ssh 실행 파일 없음 → OpenSSH
  클라이언트 설치 (…Windows: 설정 > 시스템 > 선택적 기능 > OpenSSH 클라이언트)`. Android 프로젝트의 `--ssh`, `--ssh` 없는 `--ssh-key`·`--ssh-user`,
  `--demo` 와 `--ssh` 의 조합은 거부된다. 로컬 사본(`--db`)의 실패: `신뢰 저장소 사본 파일 없음`, `신뢰 저장소 사본 크기 상한(32MB) 초과`,
  `신뢰 저장소 사본 읽기 실패`, `신뢰 저장소 사본 해석 실패: SQLite 데이터베이스 아님 또는 손상 (…)` (종료 코드 1).

### 5.17 Burp Suite·Caido 실시간 전송 확장 (contrib)

mitmproxy 애드온과 같은 `xraygun.flow/1` `response` 이벤트를 같은 보호 규칙(항상 `Content-Length`, Bearer 토큰, 배치 500건 이하, 본문 8 MiB 이하)으로
`POST /api/flows` 에 보내는 Burp Suite 확장과 Caido 백엔드 플러그인. 저장소 `contrib/` 아래의 독립 소스(xraygun 패키지를 import 하지 않음, 휠·sdist 미포함)이며
설정 전체·필드 대응·검증 상태는 각 README(`contrib/burp-xraygun-forwarder/README.md`, `contrib/caido-xraygun-forwarder/README.md`). 두 구현 모두 관찰 전용
(Burp 처리기는 받은 메시지를 그대로 반환, Caido 응답 이벤트는 읽기 전용)이며 점검 권한이 확인된 자기 소유 앱·테스트 기기의 트래픽에만 쓴다.

- Burp Suite 실시간 전달: `contrib/burp-xraygun-forwarder`(Montoya 확장, `gradle jar` 후 Extensions → Installed → Add)가 Proxy 응답이 기기로 돌아가기 직전의
  요청·응답 한 쌍을 애드온과 같은 `xraygun.flow/1` 계약으로 `POST /api/flows` 에 배치 전송 (설정 키는 애드온 옵션과 같은 `xraygun_*`, 토큰은 환경 변수
  `XRAYGUN_INGEST_TOKEN`, Burp 없이 `java -jar xraygun-burp-forwarder-0.1.0.jar --url <수집 주소>` 로 연결 시험, 실제 Burp·실기기 미검증).
- Caido: 내보내기(JSON 또는 CSV) → `xraygun flows import`, 또는 실시간 전달 백엔드 플러그인 `contrib/caido-xraygun-forwarder`
  (`node build.mjs` → `dist/plugin_package.zip` 을 Caido Plugins 화면에서 설치, 설정은 Caido 환경 변수 `XRAYGUN_URL`·`XRAYGUN_INGEST_TOKEN`·
  `XRAYGUN_SESSION`·`XRAYGUN_BODY_LIMIT`·`XRAYGUN_MASK_MODE`·`XRAYGUN_MASK_HEADERS`·`XRAYGUN_BATCH_SIZE`·`XRAYGUN_BATCH_MS`·`XRAYGUN_QUEUE`·
  `XRAYGUN_LISTENER`·`XRAYGUN_IN_SCOPE_ONLY`, 값이 없으면 Caido 프로세스 환경 변수). 플러그인은 요청·응답 쌍마다 애드온과 같은 `xraygun.flow/1`
  `response` 이벤트(같은 마스킹 모드·본문 규칙, `source.tool: caido` → 통계 출처 `Caido`)를 같은 보호 규칙(Content-Length, Bearer 토큰,
  배치 500건, 8 MiB)으로 보내고 연결 실패 시 대기열에 보존했다가 재연결 후 순서대로 전송한다. 보존 대기열은 플러그인 실행 중에만 유지
  (Caido 백엔드 SDK 에 종료 이벤트가 없어 비활성화·재적재·Caido 종료 시 남은 이벤트 소실 → Caido HTTP 기록을 내보내
  `xraygun flows import <파일> --kind caido_json` 으로 보충). TLS 실패·WebSocket·비HTTP TCP 이벤트는 Caido 백엔드
  SDK 에 없어 전달하지 않는다 (설정 표·필드 대응·실기기 미검증 목록은 플러그인 README).

본문 charset 은 두 확장 모두 애드온과 같은 Python 3.13 코덱 해석 (`codecs.lookup` 이름 규칙, 잘못된 바이트의 대체 문자 개수 포함):
UTF-8·UTF-16·UTF-32 계열, 1바이트 표 코덱 73종(latin-1·cp1252·iso8859-*·koi8-* 등), euc_kr(`ks_c_5601-1987`·`EUC-KR` 포함)·cp949(`UHC`·`ms949`)
이식 → EUC-KR·cp949 본문의 한국어 자격증명 키(`계좌`·`비밀번호`·`주민`)도 애드온과 같이 마스킹. 이식하지 않은 코덱(일본어·중국어 다중 바이트,
ISO-2022, HZ, UTF-7, johab 등)은 본문이 원문 그대로 해석되는 ASCII 일 때만 같은 텍스트, 그 밖에는 본문 전체를 `<masked:N>` 자리표시자로 전송
(원문 증적이 필요하면 mitmproxy 애드온 경로). 공용 자료는 생성기 `contrib/tools/gen_pycodecs.py` 의 산출물 (Caido `src/pycodecs.js`,
Burp `pycodecs.json`). 수집 토큰은 mitmproxy 애드온과 두 확장 모두 줄바꿈·제어 문자·Latin-1 밖 문자를 설정 오류로 거부 (토큰 값은 기록하지 않고
길이·위치·코드 값만 표시).

| 구분 | Burp Suite 전송 확장 | Caido 전달 플러그인 |
|---|---|---|
| 빌드 | `cd contrib/burp-xraygun-forwarder && gradle test jar` → `build/libs/xraygun-burp-forwarder-0.1.0.jar` (JDK 21·Gradle 8, Maven Central 의 `montoya-api` 2025.12·`org.brotli:dec` 0.1.2; 원본 트리 밖 빌드는 `-Pxraygun.buildDir=<디렉터리>`) | `node contrib/caido-xraygun-forwarder/build.mjs [--out <디렉터리>]` → `dist/plugin_package.zip` (node 20.6 이상, 의존성 없음, 같은 입력이면 같은 ZIP 바이트) |
| 설치·적재 확인 | Burp → Extensions → Installed → Add (Extension type `Java`) → Output 탭 `xraygun 전송 시작 → http://127.0.0.1:8765/api/flows (세션 auto, 배치 20건·200ms, 마스킹 full, 토큰 …)` | Caido Plugins 화면의 패키지 설치 → 백엔드 로그 `[xraygun] xraygun 전송 시작 → http://127.0.0.1:8765/api/flows (…)` (화면 이름은 Caido 버전에 따라 다를 수 있음, 실기기 미검증) |
| 설정 위치 | 설정 탭 `xraygun`(적용·연결 시험·기본값, 상태 줄) 또는 설정 파일(시스템 속성 `xraygun.burp.config` → 환경 변수 `XRAYGUN_BURP_CONFIG` → `$HOME/.xraygun/burp-forwarder.properties`, 파일 값 우선), 키 `xraygun_url`·`xraygun_token`·`xraygun_session`·`xraygun_body_limit`·`xraygun_mask_headers`·`xraygun_mask_mode`·`xraygun_batch_size`·`xraygun_batch_ms`·`xraygun_queue` + `xraygun_scope_only`·`xraygun_enabled` | Caido Environment 화면의 변수 (위 목록, 5초마다 다시 읽고 바뀐 값만 적용, 잘못된 값은 `설정 오류: <변수> 값 "<값>" → <필요 형식> → 이전 설정 유지`) |
| 수집 토큰 | 설정 탭 입력(그 Burp 실행 동안만), 설정 파일 `xraygun_token`, Burp 실행 셸의 `XRAYGUN_INGEST_TOKEN` (Burp 환경 설정에 저장하지 않음) | Caido 변수 `XRAYGUN_INGEST_TOKEN` (Caido 비밀 변수 권장, 로그·상태에는 설정 여부만) |
| 전달 범위 | Proxy 도구 트래픽 (`xraygun_scope_only: true` 면 Target scope 안만; Repeater·Intruder·Scanner 요청 제외) | Caido 프록시를 거친 요청·응답 쌍 (`XRAYGUN_IN_SCOPE_ONLY: true` 면 Caido 범위 안만; Replay·Automate 포함 여부는 실기기 미검증) |
| 배치 압축 | 8 KiB 초과 배치 gzip | 없음 (런타임에 압축 모듈 없음, 7 MiB 초과 배치 절반 분할) |
| 통계 출처 | `xraygun flows stats` 의 `Burp` (`source.tool: burp`, `metadata.burp_message_id`) | `xraygun flows stats` 의 `Caido` (`source.tool: caido`, `metadata.caido_request_id`) |
| 연결 시험 | `XRAYGUN_INGEST_TOKEN=<토큰> java -jar xraygun-burp-forwarder-0.1.0.jar --url http://127.0.0.1:8765/api/flows` (빈 배치, 저장소에 플로우를 남기지 않음; 종료 코드 0 정상·1 거부(401·403·404)·2 연결 실패), 설정 탭 `연결 시험` | 백엔드 로그 `[xraygun]` 줄: 실패 시 `수집 서버 연결 실패(…) → 대기열 보존 N건` 또는 `xraygun 전송 실패 누적 N건: 수집 토큰 불일치(401) → …` |
| 검증 상태 | 개발 환경: Gradle 빌드·JUnit, 골든 사례 21건(EUC-KR·ks_c_5601-1987·cp949·utf-16-le·latin-1·UTF-8 서로게이트 바이트 본문 포함)이 애드온 `build_event` 출력과 바이트 단위 동일, charset 해석이 Python 코덱과 동일(이식 코덱 전부, euc_kr·cp949 의 모든 2바이트 쌍), 실제 xraygun 수집 서버 전송·저장 확인. 실제 Burp 미검증·실기기 미검증 | 개발 환경: node 와 QuickJS 엔진(WASM 빌드) 실행, 애드온 함수와의 마스킹·이벤트 동등성, charset 해석이 Python 코덱과 동일(Burp 확장과 같은 자료·같은 비교 범위), 실제 xraygun 수집 서버 수집 확인. Caido 런타임 실기기 미검증 |

운영자 환경 확인 절차 (두 도구 공통)

1. `xraygun serve -p xraygun.yaml` (`traffic.enabled: true`). 토큰을 쓰면 서버 셸과 Burp 실행 셸(또는 Caido 변수)에 같은 `XRAYGUN_INGEST_TOKEN`.
   Burp·Caido 가 다른 호스트면 그 호스트에서 `ssh -L 8765:127.0.0.1:8765 <xraygun 호스트>` 터널 후 기본 수집 주소 사용 (13절).
2. 기기 프록시를 Burp·Caido 리스너로 지정하고(5.15절) 신뢰 단계에 맞는 CA 를 설치한 뒤(Burp `cacert.der`, Caido `http://<호스트>:8080/ca.crt`) 캡처 세션 시작
   (`xraygun flows session start --ca-trust none|user|system`).
3. Burp 는 jar 연결 시험(위 표) 후 등록해 Output 탭의 시작 줄, Caido 는 패키지 설치 후 백엔드 로그의 `[xraygun]` 시작 줄 확인.
4. 앱 기능 수행 뒤 `xraygun flows stats` 의 `출처: … Burp N`(또는 `Caido N`), `xraygun flows list --limit 5`, `xraygun flows show <id>`(마스킹된 헤더·본문),
   대시보드 플로우 상세 `세션·출처` 확인. Burp 확장을 내리면 Output 탭에 `xraygun 전송 종료: 전송 N건, 실패 N건, 폐기 N건, 서버 거부 N건`.
5. 리스너 귀속: Burp 리스너는 기기가 접속하는 주소에 바인딩해야 `traffic.proxy_listen` 과 같은 `client.sockname` 이 되어 `listener` 근거가 붙고(모든 인터페이스
   리스너는 `*:8080` 형태로 전달되어 불일치, Montoya 값 형식은 실제 Burp 미검증), Caido 는 `XRAYGUN_LISTENER` 를 `traffic.proxy_listen` 과 같은 값으로 둔다.
   IPv6 리스너는 서버가 `client.sockname` 을 `[::1]:8080` 표기로 정규화해 `traffic.proxy_listen: "[::1]:8080"` 과 비교한다 (대괄호 유무·전개형 표기
   차이 무관, P14 이전 `::1:8080` 불일치 해소). 두 경로 모두 기기 소스 포트를 싣지 않아(`client.port: null`, 호스트 API 에 값 없음: Montoya 2025.12
   `InterceptedRequest` 의 연결 정보는 `listenerInterface()`·`sourceIpAddress()`·`destinationIpAddress()` 뿐, Caido SDK `Request` 는 대상
   호스트·포트·TLS 만) 소켓 소유자 UID 귀속(5.14절)은 적용되지 않고, 프록시 모드 `client.mode` 도 보내지 않는다. 그 밖의 제한은 13절.

## 6. 점검 흐름

1. 환경 점검: `xraygun doctor -p xraygun.yaml` 로 도구, 기기 연결, 기기 사용자, 엔진 설정과 후킹·트래픽 구성 요소(`frida`, 브리지 번들, 기기 frida-server 버전,
   `mitmdump`, 프록시 리스너, 기기 프록시, 프록시 CA 신뢰, 트래픽 수신)를 확인한다. `xraygun init` 으로 만든 설정에서 `hooks.enabled`·`traffic.enabled` 를 켜고
   `target.package`·`target.device` 를 적는다 (프로젝트 하나 = 기기 하나 = 활성 캡처 세션 하나; 두 번째 기기는 별도 프로젝트 파일·증적 디렉터리·서버 포트·프록시 리스너).
2. 대상 선택과 입력 준비: Android 는 `xraygun pull --list` 로 패키지를 고른 뒤 `xraygun pull --decompile --update` 로 APK 추출·디컴파일·
   artifact.json 기록·설정 갱신을 한 번에 수행한다. iOS 는 복호화 IPA/`.app` 과 선택적 소스를 `target` 에 지정한다 (4절).
3. 기기 프록시·CA (Android): `xraygun proxy set --usb 8080`(또는 `HOST:PORT`) → `xraygun ca check --file <CA>` → 필요한 단계에서 `xraygun ca push`(사용자 저장소 설치 파일),
   `xraygun ca install --dry-run` → `--confirm TOKEN`(시스템 저장소 tmpfs 주입). iOS 는 `xraygun proxy guide --ios` 의 수동 절차 (3절), 탈옥 기기의 전체 신뢰는
   `xraygun ca check --ssh root@<기기 IP>` 로 확인 (5.16절).
4. 프록시 실행: 두 번째 터미널에서 `xraygun proxy addon-path` 가 출력한 `mitmdump -s … --set xraygun_url=http://127.0.0.1:8765/api/flows --set xraygun_session=auto`
   (토큰은 환경 변수 `XRAYGUN_INGEST_TOKEN`)를 실행한다. Burp 는 전송 확장(`contrib/burp-xraygun-forwarder`), Caido 는 실시간 전달 플러그인
   (`contrib/caido-xraygun-forwarder`, Caido 환경 변수 `XRAYGUN_URL`·`XRAYGUN_INGEST_TOKEN`)으로 실시간 전송하고(5.17절), 내보내기 파일(Burp Save items XML,
   Caido JSON·CSV)은 `xraygun flows import` 또는 `traffic.watch_dir` 로 넘긴다.
5. 서버 시작: `xraygun serve -p xraygun.yaml` (또는 `xraygun start`). 엔진이 기기 연결을 확인하고 점검 환경(`adb.device_info`/
   `ios.device_info`)과 아티팩트(sha256·버전)를 기록한 뒤 자동 점검 1회를 실행해 정적 분석 결과와 기기 상태가 `양호 / 취약 / 확인필요`
   로 채워지고, 입력이 없는 항목은 `미점검` 으로 남는다. 후킹 서비스는 자동 부착(`hooks.autostart`)하며 앱이 아직 실행되지 않았으면 `앱 대기` 로 3초마다 재확인하고,
   트래픽 서비스는 활성 캡처 세션이 없으면 `자동 시작` 세션(`ca_trust: unknown`)을 연다. 이전 상태 파일이 있으면 판정·비고·증적·이력과 플러그인 누적 상태를,
   24시간 안의 이전 후킹 세션이 있으면 그 관측 버퍼를 이어서 쓴다.
6. 후킹 스크립트: 점검 대상에 맞는 관측을 `hooks/` 에 저장한다 — `xraygun hooks new NAME --template java-method --items STORAGE-01` → 훅 대상 수정 → `xraygun hooks lint`.
   `autorun: true` 스크립트는 다음 부착(또는 `xraygun hooks load NAME`)부터 적용되고 머리말 `items` 의 항목에 `hook.observe` 행이 자동 연결되어 스크립트의
   판정·태그가 그 행을 정한다 (docs/HOOKS.md). 앱 데이터를 초기화하고 다시 보려면 `xraygun hooks restart`(새 세션, 이전 증적 보존).
7. 캡처 세션과 피닝 사다리: `xraygun flows session start --ca-trust none` → 앱 기능 수행 → `stop`, 이어서 `--ca-trust user`(Android 사용자 저장소 설치 뒤),
   `--ca-trust system`(시스템 저장소·전체 신뢰 뒤) 순으로 단계마다 세션 하나씩. NETWORK-04 는 `none` 세션, NETWORK-05 는 `user` 세션, NETWORK-06 은 `system` 세션을 각각
   읽으므로 다음 단계로 넘어가도 이전 판정이 유지된다. TLS 하한 하향 단계(`mitmdump --set tls_version_client_min=TLS1`)는 `--tls-floor-lowered` 세션으로, SSL Kill Switch 등
   기기 전역 신뢰 변경은 `--tweak` 으로 기록한다. 우회(technique) 스크립트를 적용한 구간의 복호화 트래픽은 피닝 부재 근거에서 제외되고 `flow.sensitive`/`flow.session` 분석에만 쓰인다.
8. 모니터링: 앱을 조작(로그인, 결제, 개인정보 조회 등)하면서 주기 플러그인(logcat/syslog 민감정보, 클립보드, FLAG_SECURE, 스크린샷,
   WebView 디버깅 소켓, 루팅·탈옥·계측 탐지, 데이터 디렉터리·DB·WAL 스캔)과 후킹·트래픽 스펙(`hook.*` 15–30초·`flow.*` 20–30초 주기 재평가, 판정 메시지·플로우 태그 수신 시 즉시)이
   누적한 증적을 대시보드 `로그 · 후킹 · 트래픽` 패널과 상세 패널, TUI(`h` 로 하단 패널 전환)에서 확인한다. 기기를 분리하면 헤더 배지가 `기기 미연결` 로 바뀌고 기기 플러그인은
   보류되며, 다시 연결하면 보류된 스펙이 즉시 실행된다 (후킹 서비스는 재부착). 새 빌드로 APK·소스를 교체하면 정적 점검이 자동으로 다시 실행된다.
9. 수동 확정과 증적 지정: `확인필요` 항목과 `미점검` 수동 항목은 상세 패널의 점검 절차(howto, MASTG-TEST ID)와 증적(스크린샷 갤러리, 후킹 관찰, 트래픽 포함)을 근거로
   `양호 / 취약 / 해당없음` 을 확정하고 비고에 근거를 남긴다. 결정적인 요청·후킹 이벤트는 `xraygun flows pin FLOW_ID --item ID`, `xraygun hooks pin SEQ --item ID` 또는 대시보드의
   `증적 지정…` 으로 항목에 붙인다 (집계·초기화에도 유지, 리포트에 기재). 확정된 항목은 잠금되어 주기 점검이 덮어쓰지 않는다(주기 예약 보류). 같은 상태로 확정한 행위와 비고
   수정도 이력(`confirm`/`note`)에 남는다. 잘못 확정했으면 `미점검(초기화)` 으로 되돌리면 전체 스펙이 다시 실행된다 (후킹·트래픽 버퍼는 유지).
10. 재점검: 설정을 바꾼 뒤에는 서버를 다시 시작하고(`xraygun.yaml` 은 재로드되지 않음; 후킹 관측은 복원), 입력 파일만 바꿨으면 입력 감시가 정적 점검을 다시
    돌린다. 수동으로는 `xraygun run --all` 또는 항목별 `run`(대시보드·TUI 의 재점검). 잠금 항목을 자동 결과로 되돌리려면 명시적 잠금 해제가
    필요하다 — CLI `run ITEM --include-locked`(또는 `--all --include-locked`), TUI `R`, 대시보드 재점검 버튼의 확인 대화상자.
11. 리포트와 정리: 진행률 100% 또는 점검 종료 시점에 `xraygun flows session stop` 으로 캡처 세션을 닫고(`flow.*` 최종 평가) `xraygun report -o ...` 로 Markdown/JSON 을
    저장한다. 리포트 머리에 기기 연결 상태, 점검 환경, 아티팩트(해시·버전·서명자), `## 후킹 관찰`(세션·스크립트·우회 구간), `## 트래픽 요약`(캡처 세션 표·호스트 인벤토리·
    피닝 평가)이 기록되어 재점검 시 같은 빌드·같은 조건인지 식별할 수 있다. 점검 뒤 `xraygun proxy clear`·`xraygun ca uninstall`(또는 재부팅)로 기기 설정을 되돌린다.
    상태 파일(`state_file`)에 판정·비고·증적·이력과 누적 상태가 남아 있어 서버를 다시 시작해도 이어서 진행할 수 있다.

실기기 수용 점검 절차 (후킹·트래픽; 자동 테스트는 기기 없이 실행되므로 점검자의 기기에서 1회 확인)

1. 호스트 `frida` 와 같은 버전의 frida-server 를 루팅 Android 기기에서 root 로 실행하고 `xraygun doctor -p xraygun.yaml` 의 `frida`·`브리지 번들`·`frida-server (기기)`·`후킹 스크립트` 행이 정상인지 확인.
2. 앱 실행 전에 `xraygun serve` 를 시작해 `앱 대기` → (앱 실행) → `부착됨` 전이를 확인. 알려진 앱에서 `crypto_params_android` 이벤트가 후킹 패널에 보이는지 확인.
3. `xraygun serve` 를 재시작해 복원된 버퍼(`복원 세션 … 포함`)로 판정이 유지되는지 확인.
4. 같은 Java 메서드(`Cipher.getInstance`)를 후킹하는 스크립트 두 개를 적용한 뒤 먼저 적용한 것을 해제해도 두 번째 훅이 계속 동작하는지 확인 (공유 훅 대상 규칙 완화 여부 결정).
5. `xraygun proxy set --usb 8080` → `xraygun ca check` → `xraygun ca push` 후 설정 앱에서 `Download/mitmproxy-ca.cer` 로 사용자 저장소 설치 → `ca check` 로 `user` 확인.
6. `ca_trust` 단계마다 캡처 세션 하나씩 돌려 NETWORK-04/05/06 이 마지막 단계 뒤에도 각자의 판정을 유지하는지 확인.
7. `xraygun proxy status` 의 기기 시각 차이(`adb shell date +%s`)와 후킹 상태의 `skew_ms` 값 확인, HAR 파일 하나를 `xraygun flows import` 로 가져와 호스트 인벤토리·항목 판정 반영 확인.
8. 탈옥 iOS 기기에서 build.frida.re 패키지 설치 후 1–3 을 반복하고 `xraygun proxy guide --ios` 절차로 프록시·CA 를 설정한 뒤 `xraygun ca check --ssh root@<기기 IP>` 로
   등록·전체 신뢰 판정을 확인하고(설정 화면의 스위치 상태와 대조, 13절의 실기기 미검증 사항) `xraygun flows session start --ca-trust system` 으로 기록.
9. Android Wi-Fi 전송(또는 WireGuard 전송 + `traffic.wireguard_apps`) 캡처에서 `xraygun flows show ID --json` 의 `attribution.socket_owner`·`wireguard`·`hook_match` 와
   스냅샷 `traffic.attribution_sources`(`uid_lookup.access` 가 `shell`·`adb-root`·`su` 중 무엇인지)를 확인 (5.14절, 13절의 실기기 미검증 사항).
10. Burp 전송 확장·Caido 전달 플러그인을 쓰면 5.17절의 확인 절차로 `xraygun flows stats` 출처 건수와 마스킹된 플로우 상세를 확인.

## 7. 판정 상태 정의와 집계 규칙

항목 상태

| 코드 | 표시 | 의미 |
|---|---|---|
| `pending` | 미점검 | 자동 점검 미실행 또는 조건 미충족(모든 플러그인 skip), 수동 항목의 초기 상태 |
| `running` | 점검중 | 플러그인 스레드가 실제로 실행 중 (표시 전용, 수동 설정 불가). 실행 슬롯을 기다리는 항목은 직전 상태를 유지한 채 `대기`(`queued`), 기기 미연결로 보류된 항목은 `기기 대기`(`device_wait`) 로 구분 표시 |
| `pass` | 양호 | 자동 점검 통과 또는 점검자 확정 |
| `fail` | 취약 | 자동 점검에서 취약 판정 또는 점검자 확정 |
| `review` | 확인필요 | 자동 증적은 있으나 점검자 확인이 필요하거나, 접근 불가·네트워크 실패·마스킹으로 판단 보류 |
| `na` | 해당없음 | 대상 플랫폼에 해당하지 않는 항목(자동 설정) 또는 점검자 확정 |
| `error` | 오류 | 플러그인 실행 오류 (도구·기기 오류, 입력 손상, 시간 초과). 재점검 또는 수동 확정 필요 |

자동 점검 결과(`CheckResult.status`)는 `pass | fail | review | error | skip` 이며 항목 집계 규칙은 다음과 같다.

- 우선순위 `fail > review > error > pass`. `skip` 은 집계에서 제외하고 "미수행" 으로 비고에 덧붙인다.
- 모든 플러그인이 `skip` 이면 항목은 `pending` 으로 남고 비고에 `자동 점검 조건 미충족: [플러그인] 사유` 를 기록한다. 갱신 시각·주체(`updated_at`/`updated_by`)는
  판정 근거(상태, 실행한 스펙의 상태·요약, 잠금 해제)가 바뀔 때만 갱신하고 마지막 실행 시각은 `evaluated_at` 에 따로 둔다(TUI·대시보드의 `최근 점검` 열은 둘 중
  늦은 시각, 상세와 JSON 리포트는 둘 다 표시); 실행한 스펙이 전부 skip 이고 상태가 그대로면 로그도 남기지 않는다.
- 비고(`note`)는 활성 결과를 `[플러그인] 요약; [플러그인] 요약` 형식으로 이어 붙인 자동 요약이며, 증적(`evidence`)은 플러그인별
  요약 줄과 증적 줄(플러그인당 최대 40줄)을 모은다. 플러그인이 남긴 파일(`data.files`)은 항목 페이로드 `files` 로 따로 노출된다.
- 대상 플랫폼이 아닌 항목은 엔진 시작 시 `na`(`대상 플랫폼(android)에 해당 없음`)로 설정된다. 플러그인의 `platforms` 가 대상 플랫폼을
  포함하지 않는 스펙(예: iOS 대상의 `adb.*`)은 예약·실행하지 않으므로 타 플랫폼 스펙이 주기마다 공회전하지 않는다.
- 플러그인 1회 실행은 `timeout`(체크리스트 check 정의, 기본 120초, 5–3600) 안에 끝나야 한다. 초과하면 엔진이 `플러그인 시간 초과(Ns) →
  백엔드 응답·입력 크기 확인` 오류 결과로 대체하고 실행 슬롯을 즉시 해제하며, 스레드에는 협조 중단(`ctx.cancel_event`)을 요청한다
  (강제 종료는 없음, 경고 로그 기록).
- 동시 실행은 `engine.max_parallel`(기본 4) 스레드로 제한된다. 한 항목 안의 스펙은 순차, 항목 간은 최대 max_parallel. `running` 은 첫
  플러그인이 슬롯을 얻은 뒤에만 설정되고 `summary.running`/`summary.queued` 가 실제 실행 수와 대기 수를 구분한다.
- 수동 판정(`pass/fail/review/na`)은 `locked=True` 로 고정되어 자동 점검·주기 점검이 덮어쓰지 않고 주기 예약도 제거된다. 자동 점검 도중
  점검자가 판정을 입력하면 수동 판정·비고·증적을 유지하고 자동 결과는 `results`/`auto_summary` 에만 반영한다. 잠금은 `pending` 초기화
  (결과·증적·`auto_summary`·플러그인 누적 상태·기기 보류 목록을 비우고 다음 틱에 전체 스펙 재실행) 또는 잠금 해제 재점검
  (`run_item(unlock=True)`: CLI `--include-locked`, TUI `R`, 대시보드 확인 대화상자)으로만 풀린다. 잠금 해제 재점검에서 실행한 스펙이 전부 skip 이면 교체할
  자동 결과가 없으므로 수동 판정·잠금을 유지한다 (`results`/`auto_summary` 에만 미수행 사유, 갱신 시각·주체·이력 불변).
- 점검자 비고(`note_manual=True`)는 자동 점검이 보존하고, 자동 요약은 `auto_summary` 에 따로 기록한다. 비고가 없으면(`note_manual=False`)
  `note` 는 `auto_summary` 를 그대로 반영하며, 빈 비고 입력은 비고 삭제로 `note` 가 자동 요약 표시로 복귀한다. 이전 형식 상태 파일(note 단일
  필드)은 `updated_by` 가 `auto(` 로 시작하지 않는 비고를 점검자 입력으로 간주한다.
- 이력(`history`: 시각, 상태, 판정자, 비고 앞 200자, 종류)은 최대 50건. 종류 `kind` 는 `auto`(자동 점검으로 상태 변화) / `manual`(수동 판정으로
  상태 변화) / `confirm`(같은 상태로 수동 확정, 잠금) / `note`(비고만 변경). 이전 형식(kind 없음)은 그대로 보존한다.
- 기기 연결 해제 중에는 기기 플러그인 스펙을 보류하고(오류 결과를 쌓지 않음), 실행한 스펙이 없는 항목은 상태·결과·갱신 시각을 그대로 둔 채
  비고에만 `기기 미연결 대기: <플러그인>` 을 표시한다(점검자 비고는 보존). 재연결 시 표시를 걷고 보류한 스펙을 `auto(device)` 로 즉시 실행한다.
- 요약 지표: `applicable = total - na`, `done = pass + fail`, `progress = done / applicable`, `fail_high` = 심각도 `상` 취약 건수.
- 주기 플러그인(`interval`)은 잠금·점검중·해당없음 항목을 건너뛰며, 다음 실행까지 남은 초(`next_run`)를 UI 에 표시한다. 잠금 항목의
  `next_run` 은 null 이며 UI 는 `주기 점검 보류 (수동 판정 고정)` 으로 표시한다.
- 항목 이벤트(`item`)는 발행 시각 `ts` 를 담는다(로그 이벤트와 같은 기준, 클라이언트 정렬·서버 시각 표시용). 상태 갱신 시각
  `state.updated_at` 과는 별개이며, 점검중 전환은 `updated_at` 을 바꾸지 않는다.

- 후킹(`hook.observe`·`hook.probe`)·트래픽(`flow.*`) 스펙은 모두 주기 스펙이며 실행마다 세션 버퍼(후킹 이벤트·캡처 세션의 플로우) 전체를 다시 평가해 같은 입력이면 같은
  판정을 돌려준다(멱등). 판정은 늦게 `양호 → 취약` 으로 바뀔 수 있고 존재 기반 테스트는 `확인필요 → 양호` 로 올라간다. 스크립트의 `finding`/`verdict` 메시지와 플로우 태그
  수신, 세션 종료(`hook-end`/`flow-end`)는 주기와 별도로 즉시 재평가를 일으키며 이력의 판정자는 `auto(hook)`, `auto(hook-end)`, `auto(flow)`, `auto(flow-end)` 다.
- 후킹 세션이 부착되지 않았고 버퍼가 비어 있으면(`대기`, `연결 중`, `앱 대기`), 또는 트래픽 서비스가 플로우를 한 건도 받지 않았고 운영자 세션도 없으면 `hook.*`/`flow.*`
  플러그인은 `skip` 을 돌려주어 항목이 `미점검`(`자동 점검 조건 미충족`)으로 남는다. 분리된 세션이라도 버퍼가 있으면 그 버퍼로 평가한다(`세션 분리(…) → 분리 전 관측 버퍼로 평가`).
  후킹 서비스 오류는 `오류`, 부착 직후 앱 종료(`startup_terminated`)는 `확인필요`(RESILIENCE-10/19 참조), 우회(technique) 스크립트 적용 중(`suspend_on` 일치 또는 머리말 `items`
  지목, `flow.pinning` 은 피닝·SSL 관련 이름)은 `확인필요` `우회 스크립트 … 적용 중 → 판정 보류, 해제 후 재평가` 다.
- `hook.*` 스펙은 기기 플러그인으로 예약되지만 보류 기준은 "adb/libimobiledevice 연결 또는 후킹 서비스 도달" 이다 — `hooks.remote`·adb 없는 호스트·Windows iOS 에서도 후킹
  서비스가 부착되면 `hook.*` 행이 실행되고 `기기 미연결 대기` 는 `ios.*`/`adb.*` 행에만 남는다. `flow.*` 는 호스트 측 플러그인으로 기기 연결과 무관하다.
- 항목 초기화(`pending`)는 후킹·트래픽 플러그인의 상태(`since`, `seen` 신규 표시, 라우팅 디바운스)만 비우고 관측 버퍼·플로우 저장소는 유지한다. 관측을 비우고 다시 보려면
  `xraygun hooks restart`, 플로우 단계를 나누려면 새 캡처 세션을 연다. `flow.pinning` 은 항목별로 자기 단계의 세션(NETWORK-04 `none`, NETWORK-05 `user`, NETWORK-06 `system`)을,
  `flow.tls` 는 최근 `--tls-floor-lowered` 세션을, 나머지 `flow.*` 는 `session` 파라미터(`current` 기본 = 활성 세션 또는 최근 종료 세션, `latest`, `all`, `unsessioned`, `cap-…`)로 고른다.

심각도는 `상(high) / 중(medium) / 하(low) / 정보(info)`, 방식은 `자동(auto) / 자동+수동(hybrid) / 수동(manual)` 으로 표시한다.

실시간 표 — 어떤 항목이 언제 갱신되는가

`interval` 은 주기 보장이 아니라 "최소 간격" 이다: 스케줄러는 1초 틱마다 만기된 스펙을 실행하고 실행이 끝난 시점 + interval 로 다시
예약하므로 실효 주기는 `실행 시간 + interval + 최대 1초` 이며, 실행 중인 항목은 건너뛴다(중첩 실행 없음). 주기 스펙 89개는 기기
플러그인(`adb.*`·`ios.*` 동적 24개, `hook.*` 48개)과 트래픽 플러그인(`flow.*` 17개)에만 있고 정적·네트워크·SCA 스펙에는 주기가 없다. 주기 스펙이 있는 항목도 같은 항목의 정적 결과(`source.grep` 등)는 이전 실행 결과가
재집계될 뿐이며, 정적 결과의 갱신은 시작 시·요청 시·입력 변경 시에만 일어난다.

| 구분 | Android 대상 | iOS 대상 |
|---|---|---|
| 주기 모니터링 (기기 폴링 10–120초; Android 17개·iOS 5개 항목) | STORAGE-01 `adb.prefs_plaintext` 60 · `adb.sqlite_scan` 120, STORAGE-03 `adb.file_permissions` 120, STORAGE-07 `adb.logcat_sensitive` 10, STORAGE-08 `adb.allow_backup` 60, CRYPTO-02 `adb.logcat_sensitive` 15, AUTH-08 `adb.prefs_plaintext` 60, NETWORK-03 `adb.proxy_settings` 120, NETWORK-05 `adb.proxy_settings` 120, PLATFORM-03 `adb.clipboard` 10, PLATFORM-13 `adb.flag_secure` 30 · `adb.screenshot` 30, RESILIENCE-01 `adb.root_detection` 30, RESILIENCE-04 `adb.emulator_detection` 60, RESILIENCE-13 `adb.logcat_sensitive` 15, RESILIENCE-15 `adb.debuggable` 60, RESILIENCE-16 `adb.webview_debug` 60, RESILIENCE-19 `adb.frida_detection` 15, PRIVACY-04 `adb.logcat_sensitive` 15 | STORAGE-07 `ios.syslog_sensitive` 15, CRYPTO-02 `ios.syslog_sensitive` 20, PLATFORM-14 `ios.screenshot` 30, RESILIENCE-02 `ios.jailbreak_detection` 30, PRIVACY-04 `ios.syslog_sensitive` 20 |
| 요청 시 (1회성) | 1회성 스펙 189개 전체(`source.grep` 94, `ios.binary_strings` 63, `manifest.*`, iOS 정적, `net.tls_scan`, `sca.osv`, `secrets.scan` 등; 주기 스펙이 있는 항목의 정적 스펙 포함). 실행 시점: 시작 시(`run_on_start`), `xraygun run`/TUI `a`·`r`/대시보드 재점검·전체 자동점검/`POST /api/run-all`, 입력 파일 변경 감지(정적 스펙만, `auto(watch)`), 기기 재연결(보류된 기기 스펙, `auto(device)`), 미점검 초기화(전체 스펙, `auto(reset)`) | 동일 |
| 후킹·트래픽 (`hook.*` 15–30초·`flow.*` 20–30초, 세션 버퍼 재평가) | 체크리스트의 `hook.observe` 47개·`hook.probe` 1개(48개 항목)와 `flow.*` 17개(16개 항목) 스펙이 있는 항목, `hooks/` 스크립트가 머리말 `items` 로 자동 연결된 항목. 후킹 세션 부착 중·플로우 수신 뒤에만 판정하고, 스크립트 판정 메시지·플로우 태그·캡처 세션 종료·후킹 세션 종료 시 즉시 재평가 (`auto(hook)`, `auto(flow)`, `auto(hook-end)`, `auto(flow-end)`) | 동일 |
| 수동 전용 | PRIVACY-06, PRIVACY-13 (자동 점검 없음). 자동 부분이 판정 없이 `확인필요` 만 돌려주는 항목(`adb.screenshot`/`ios.screenshot`, `adb.proxy_settings`, 루팅·탈옥·계측 흔적이 없는 기기의 RESILIENCE-01/02/19, 에뮬레이터가 아닌 기기의 RESILIENCE-04, iOS 17 이상의 PLATFORM-14)도 사실상 점검자가 확정한다 | 동일 |

- logcat 은 커서(`-T`) 기반 배치 조회라 주기 사이의 로그도 포괄하지만, iOS syslog 는 N초 표본 채취(`seconds`)이므로 표본 사이의 로그는
  누락될 수 있다. 어느 쪽도 연속 스트리밍이 아니다.
- 기기 연결 감시(`device_poll`)와 입력 변경 감시(`watch_inputs`)는 주기 스펙과 별개로 동작한다. 연결 해제 중 만기된 기기 스펙은 재연결
  직후 실행된다.
- 시간 상한이 명시된 스펙: STORAGE-01 `adb.sqlite_scan` 300초, STORAGE-03 `adb.file_permissions` 180초, RESILIENCE-02 `ios.jailbreak_detection`
  180초. 나머지는 기본 120초. 전체 표는 [docs/CHECKLIST.md](docs/CHECKLIST.md) 의 "자동 점검 플러그인" 열(주기·상한 표기).

## 8. 자동 점검 플러그인

`xraygun checks` 가 출력하는 50개 플러그인의 입력과 판정 요약. 상세 규칙은 docs/SPEC.md 5절, 사용 항목은 docs/CHECKLIST.md 의
"자동 점검 플러그인" 열 참조. "기기" 입력은 `target.device` 로 연결된 실기기(또는 `demo`)를 뜻한다. 공통 규칙: 전제 조건(입력 경로·기기·
패턴) 미충족은 skip(항목은 `미점검`), 도구·기기 명령 오류와 입력 손상은 `오류`, 접근 불가로 판단할 수 없으면 `확인필요`. 요약은
`<관찰 사실> → <영향/판단>` 형식이고 증적의 민감값은 마스킹한다. 모든 `adb.*` 플러그인은 매 실행마다 `adb get-state` 로 기기 가용성을
확인하고 Android 사용자 id(3.1절)를 증적 첫 줄에 적는다. `adb.device_info`·`ios.device_info` 는 체크리스트 항목에 연결되지 않으며
엔진이 시작·재연결 시 실행해 점검 환경으로 기록한다. 플러그인이 남긴 파일(`data.files`)은 대시보드 갤러리와 `/evidence/` 경로로 열람한다.

Android 정적 (AndroidManifest.xml: `target.manifest` 우선, 없으면 `target.apk` + androguard; `target.extra.manifests` 의 feature split 매니페스트 병합)

| 플러그인 | 플랫폼 | 입력 | 판정 요약 |
|---|---|---|---|
| `manifest.debuggable` | android | manifest/apk | `android:debuggable="true"` → 취약; 아니면 양호 |
| `manifest.allow_backup` | android | manifest/apk, res/xml | `allowBackup="false"` → 양호; true/미지정이고 백업 규칙(`dataExtractionRules`/`fullBackupContent`) 없음 → 취약; 규칙 파일이 있으면 include/exclude 목록과 함께 확인필요, 규칙 파일 미확인(res/xml 미탐색)도 확인필요; 규칙 XML 분석 실패 → 오류. targetSdk 31 이상(또는 미확인)은 `dataExtractionRules`, 30 이하는 `fullBackupContent` 를 우선 해석 |
| `manifest.cleartext` | android | manifest/apk | `usesCleartextTraffic="true"` → 취약; 미지정·NSC 없음이고 targetSdk<28 → 취약, targetSdk 미확인(apktool.yml·build.gradle 없음) → 확인필요; NSC 사용 → 확인필요(값은 `manifest.nsc` 가 판정); 그 외(targetSdk≥28 또는 `usesCleartextTraffic="false"`) → 양호 |
| `manifest.nsc` | android | manifest/apk + res/xml NSC | `cleartextTrafficPermitted="true"`, 비디버그 `<certificates src="user">`, 만료된 pin-set → 취약; `debug-overrides` 선언, `base-config` 미선언+targetSdk<28(또는 미확인) → 확인필요; NSC 미사용·파일 미확인 → 확인필요; 이상 없음 → 양호(pin-set 유무 기재); XML 분석 실패 → 오류 |
| `manifest.exported` | android | manifest/apk | exported 판정은 명시 속성, intent-filter 암시, provider 의 targetSdk<17 기본값(런처 액티비티 제외). 권한 보호 없는 exported 컴포넌트(provider 는 read/write 중 한쪽만 보호 포함), normal/dangerous 권한만으로 보호, 전체 경로 `<grant-uri-permission>` provider → 취약; 모두 signature 권한 보호(외부 정의 권한은 확인 필요 표기) → 확인필요; 없음 → 양호 |
| `manifest.fileprovider` | android | manifest/apk + res/xml | `<root-path>` 또는 provider `exported="true"` → 취약; `path="."` 등 광범위 경로, FILE_PROVIDER_PATHS meta-data·경로 파일 미확인 → 확인필요; 미사용·적정 → 양호; 경로 XML 분석 실패 → 오류 |
| `manifest.permissions` | android | manifest/apk, `extra_dangerous` | Android 14 기준 런타임 dangerous 권한·특수 권한·`extra_dangerous`(`android.permission.` 접두 생략 가능) 일치 목록(런타임/특수/extra 구분) → 확인필요(과다 여부 수동 판단); 없음 → 양호 |
| `manifest.deeplinks` | android | manifest/apk | 딥링크 핸들러(스킴, 호스트, autoVerify, 커스텀 스킴 수) → 확인필요; 없음 → 양호 |
| `manifest.target_sdk` | android | manifest/apk, `min_target`(33) | targetSdk < `min_target` → 취약; targetSdk 미확인 → 확인필요; 그 외 양호 |

Android 기기 (adb)

| 플러그인 | 플랫폼 | 입력 | 판정 요약 |
|---|---|---|---|
| `adb.device_info` | android | 기기 | 모델·버전·빌드 속성(ro.build.type, ro.debuggable 등), 앱 프로세스 상태, Android 사용자 목록 → 확인필요(정보, 판정 없음); getprop 전부 실패 → 오류. 엔진이 점검 환경으로 기록하는 진단용 플러그인 |
| `adb.debuggable` | android | 기기 | 패키지 flags 의 `DEBUGGABLE` → 취약(jdwp 노출 여부 병기); 플래그 없이 `adb jdwp` 에 앱 pid 노출: user 빌드(ro.debuggable=0) → 취약, userdebug/eng 빌드(ro.debuggable=1) → 확인필요(기기 속성에 의한 노출, user 빌드 기기에서 재점검), 빌드 속성 미확인 → 확인필요; flags 조회 실패 → 확인필요; 플래그 없음·jdwp 미노출 → 양호 |
| `adb.allow_backup` | android | 기기 | `ALLOW_BACKUP` 없음 → 양호; `ALLOW_BACKUP` + (targetSdk<31 또는 `DEBUGGABLE`) → 취약(원인 병기); `ALLOW_BACKUP` + targetSdk≥31 비디버그 → 확인필요(adb backup 비대상, 클라우드 백업·D2D 범위는 `manifest.allow_backup` 결과로 확인); targetSdk 미확인·flags 조회 실패 → 확인필요 |
| `adb.root_detection` | android | 기기 | 루팅 흔적(su, Magisk, test-keys, 루팅 관리 앱) + 앱 실행 중 → 취약; 흔적 있고 앱 미실행 → 확인필요(종료 여부 확인); 흔적 없음 → 확인필요(루팅 기기에서 재점검) |
| `adb.frida_detection` | android | 기기 | frida/gadget/xposed/lsposed/substrate 프로세스·27042 포트·패키지 흔적 + 앱 실행 중 → 취약; 흔적 있고 앱 미실행 → 확인필요; 흔적 없음 → 확인필요 |
| `adb.emulator_detection` | android | 기기 | 에뮬레이터 지표(ro.kernel.qemu, goldfish/ranchu, generic 지문 등) + 앱 실행 중 → 취약; 지표 있고 앱 미실행 → 확인필요; 실기기 추정 → 확인필요; getprop 전부 실패 → 오류 |
| `adb.flag_secure` | android | 기기(앱 포그라운드), `strict_windows`(false) | 포커스 창(`mCurrentFocus`)·`ty=BASE_APPLICATION` 창 중 `FLAG_SECURE` 창이 하나라도 있음 → 양호(캡처 차단); 모두 미설정 → 취약; flags 해석 불가 → 확인필요; Splash Screen·Dialog·SurfaceView 자식 창은 `정보(판정 제외)`. `strict_windows: true` 면 모든 앱 창 개별 판정(하나라도 미설정이면 취약); dumpsys 출력 없음·앱 창 없음 → 확인필요 |
| `adb.logcat_sensitive` | android | 기기(앱 실행 중), 주기 | 앱(해당 사용자)의 모든 pid 를 `logcat --pid` 로 스캔(커서 `-T`, 경계 라인 중복 제거)해 민감 패턴을 누적 → 취약(누적·신규 건수); 없음 → 양호; 앱 미실행 → 확인필요(누적 탐지가 있으면 취약 유지); ps/pidof 조회 실패·모든 pid 의 logcat 실패 → 오류. 첫 증적 줄은 `집계 시작 <시각>`, 커서·누적 수는 재시작 후에도 복원 (`patterns`, `initial_lines` 500, `keep` 30) |
| `adb.prefs_plaintext` | android | 기기(run-as/su) | `find shared_prefs files -type f -size -200k`(재귀, 최대 40개)와 DataStore(`*.preferences_pb`, protobuf 해석)의 민감 값 패턴 또는 강한 민감 키(키 이름+값) → 취약; 약한 민감 키만(값 패턴 미일치) → 확인필요; 접근 불가 → 확인필요; 없음 → 양호(DB 는 `adb.sqlite_scan`). 증적 첫 줄에 접근 방식·Android 사용자 |
| `adb.sqlite_scan` | android | 기기(run-as/su), 주기, `include_wal`(true), `max_bytes`(5MB) | databases/*.db(최대 10개)를 기기 측 `head -c max_bytes` 로 읽어 바이트 스캔(민감 패턴, CREATE TABLE 민감 컬럼), `include_wal` 이면 `<db>-wal` 프레임을 합쳐 스캔(`WAL N개 포함 스캔`) → 취약; exec-out 출력이 오류 문구(Permission denied 등)면 읽기 실패로 기록해 전부 실패 → 오류, 일부 → 확인필요; SQLite 헤더 없는 파일 → 확인필요(SQLCipher·비 SQLite 형식 수동 확인); 접근 불가 → 확인필요; DB 없음 → 양호. 체크리스트 시간 상한 300초 |
| `adb.file_permissions` | android | 기기, 주기 | 앱 데이터 디렉터리(`/data/user/<u>/<pkg>`)의 world-readable/writable 파일(find -perm, 미지원 시 ls -lR) → 취약; 외부 저장소(`/storage/emulated/<u>/Android/...`) 앱 파일 존재 → 확인필요; 데이터 디렉터리 접근 불가 → 확인필요; 없음 → 양호. 체크리스트 시간 상한 180초 |
| `adb.clipboard` | android | 기기, 주기 | `dumpsys clipboard` 텍스트 항목 민감 패턴(모든 항목·소유 패키지 해시가 바뀐 경우에만 누적) → 취약; Android 12 이상에서 내용이 길이로 치환된 출력(`{T:12}`) → 확인필요(Frida 후킹 또는 기기에서 직접 확인); HTML·URI·Intent 항목만 → 확인필요; 비어 있음·패턴 없음 → 양호; 조회 불가(권한·서비스 없음) → 확인필요; adb 명령 실패 → 오류. 첫 증적 줄은 `집계 시작 <시각>` (`patterns`, `keep` 20) |
| `adb.screenshot` | android | 기기, 주기, `keep`(20) | `exec-out screencap -p` 를 `evidence_dir/screenshots/<pkg>_<시각>.png` 에 저장(PNG 매직 검사, 최근 `keep` 개 보관, `data.files` 로 대시보드 갤러리 노출) → 확인필요(수동 확인); PNG 아님·명령 실패 → 오류; evidence_dir 미설정 → 미점검 |
| `adb.proxy_settings` | android | 기기, 주기 | 전역 프록시(`settings get global http_proxy` 등)와 네트워크별 프록시(`dumpsys connectivity` LinkProperties HttpProxy, `dumpsys wifi` HTTP proxy/PAC)를 모두 조회해 둘 다 없을 때만 `미설정(전역·네트워크별 모두 없음)`; 사용자 CA(`/data/misc/user/<u>/cacerts-added`)는 adb root·su 기기에서만 목록화, 비루팅은 `비루팅: 확인 불가` → 확인필요(정보); settings 조회 전부 실패 → 오류 |
| `adb.webview_debug` | android | 기기(WebView 화면 표시 상태), 주기 (params 없음) | `/proc/net/unix` 의 `@webview_devtools_remote_<pid>`·`@chrome_devtools_remote` 중 앱 pid 의 소켓 → 취약(`adb forward` 로 DevTools `/json` 의 페이지 url·title 최대 10개를 증적에 기록 후 forward 제거; 조회 실패는 사유만 기록); 다른 프로세스 소켓은 정보; 앱 미실행 → 확인필요(WebView 화면을 연 상태로 재점검); /proc/net/unix 읽기 불가 → 확인필요; 앱 pid 소켓 없음 → 양호; ps/pidof 실패 → 오류 |

iOS 정적 (`target.app_dir` 우선, 없으면 `target.ipa` 추출; 앱 확장 `PlugIns/*.appex` 포함)

| 플러그인 | 플랫폼 | 입력 | 판정 요약 |
|---|---|---|---|
| `ios.plist_ats` | ios | Info.plist (+ 앱 확장) | `NSAllowsArbitraryLoads=true` → 취약, 단 `NSAllowsArbitraryLoadsInWebContent`/`ForMedia`/`NSAllowsLocalNetworking` 중 하나라도 있고 MinimumOSVersion 이 10 이상(또는 미지정)이면 iOS 10 이상에서 무시되므로 정보 줄로 강등하고 세부 키만 판정; 예외 도메인의 `NSExceptionAllowsInsecureHTTPLoads=true`·`NSExceptionMinimumTLSVersion` 1.2 미만 → 취약; `InWebContent`/`ForMedia` 예외, `NSExceptionRequiresForwardSecrecy=false` → 확인필요; 완화 없음 → 양호 (`NSPinnedDomains`·`NSAllowsLocalNetworking` 은 증적). 앱 확장 Info.plist 도 같은 규칙으로 평가해 최악 상태로 집계 |
| `ios.plist_url_schemes` | ios | Info.plist + entitlements | `CFBundleURLTypes` 스킴·`associated-domains` 선언 → 확인필요(http/file 등 일반 스킴 선언은 하이재킹 가능성 표기); 둘 다 없음 → 양호 |
| `ios.entitlements` | ios | entitlements(앱 확장 포함), `check` 파라미터 | `get-task-allow`: true → 취약, 아니면 양호 / `data-protection`: `NSFileProtectionComplete`·`CompleteUnlessOpen` → 양호, 미설정·`CompleteUntilFirstUserAuthentication` → 확인필요, `NSFileProtectionNone` → 취약 / `app-attest`: 환경 유무와 무관하게 확인필요(서버 검증 확인) / `summary`: 전체 목록(비공개 entitlement 표기) → 확인필요(정보). entitlements 추출 실패 → 확인필요. 확장별 결과를 라벨과 함께 병기하고 최악 상태로 집계 |
| `ios.privacy_manifest` | ios | app_dir (+ 앱 확장) | `PrivacyInfo.xcprivacy` 없음: 실행파일(확장 포함) 문자열에 Required Reason API 심볼군(파일 타임스탬프·부팅 시각·디스크 공간·활성 키보드·UserDefaults) 사용 흔적 → 취약(사유 선언 누락), 없음 → 확인필요(선언 의무 여부 확인); 있음 → 추적 선언·수집 유형·사유 코드(승인 목록 대조)·Info.plist 사용 설명 키·실행파일 심볼 대조 결과와 불일치 목록 → 확인필요 |
| `ios.binary_protections` | ios | 실행파일(Mach-O, fat 포함; 앱 확장 실행파일 포함) | PIE 미적용 → 취약; 스택 카나리 심볼 없음 → 취약, 단 Swift 전용 바이너리(`_swift_release` 참조, `_objc_release` 없음)는 확인필요(언어 특성, C/ObjC 혼재 여부 확인); ARC 심볼 없음(Swift 런타임 참조 없는 경우) → 확인필요; 그 외 양호 (cryptid·`__RESTRICT`·최소 iOS 버전은 증적); Mach-O 해석 실패 → 오류 |
| `ios.binary_strings` | ios | 실행파일(+Frameworks, +앱 확장과 확장 내부 Frameworks) 문자열 | `source.grep` 과 같은 `patterns`/`mode`/`absent_status`/요약 규칙 (fail/review 모드의 미일치: `pass` 기본·`review`·`fail`, `absent_summary` 없으면 `pass_summary`; pass 모드: `review` 기본·`fail`). `scope: all`(기본, 주 실행파일+Frameworks+앱 확장)·`main`(주 실행파일만, 프레임워크 내부 심볼 제외), 증적은 `[설명] <바이너리>: <발췌>` 와 `범위: ...` 줄(미일치 시에도 기재). 모든 아키텍처가 FairPlay 암호화(cryptid=1) → 확인필요(복호화 IPA 로 재점검); 잘못된 `absent_status`·`scope`·정규식 → 오류 |
| `ios.bundle_inventory` | ios | app_dir | 프레임워크(버전·Privacy Manifest 유무), 링크 라이브러리·LC_RPATH, PlugIns(앱 확장), 프로비저닝 프로파일 유형(development/ad-hoc/enterprise/App Store, 만료일), 잔존 디버그 파일·디버그 라이브러리(FLEX 등), 번들 ID 와 `target.package` 불일치 → 확인필요(정보) |

iOS 기기 (libimobiledevice)

| 플러그인 | 플랫폼 | 입력 | 판정 요약 |
|---|---|---|---|
| `ios.device_info` | ios | 기기 | 기기 정보(UDID·시리얼 등 식별자 마스킹, 패스코드 미설정 표기)와 대상 앱 설치·버전 → 확인필요(정보); 미설치·설치 앱 목록 조회 불가 → 확인필요; `ideviceinfo` 실패 → 오류. 엔진이 점검 환경으로 기록하는 진단용 플러그인 |
| `ios.syslog_sensitive` | ios | 기기, 주기 | `idevicesyslog -p <프로세스>` 표본(`seconds` 4, 상태 줄 `[connected]`/`[connected:UDID]` 제거, 프로세스명 정확 일치)의 민감 패턴 누적 → 취약; 값이 `<private>`/`<mask.hash: '...'>` 로 마스킹된 일치만 있음 → 확인필요(로깅 프로파일 설치 후 재점검, 증적 `비공개(<private>) 마스킹 N건`); 없음 → 양호; 누적 스캔 라인 0 → 확인필요(앱 미실행·프로세스명 불일치·연결 문제, 판정 보류); 표본 수집 실패 → 오류. 첫 증적 줄은 `집계 시작 <시각>` (`patterns`, `keep` 30) |
| `ios.jailbreak_detection` | ios | 기기, `seconds`(2) | 탈옥 스토어·도구 번들(번들 ID 사전·고유 토큰·고유 표시명; Zebra·Odyssey·Chimera·Electra 는 번들 ID 만, TrollStore 는 사이드로드 도구로 제외) + 앱 로그 활성(상태 줄 제외) → 취약; 흔적 없음, 흔적 있으나 프로세스명 미확정·로그 표본 수집 실패·앱 로그 미관측 → 확인필요; 설치 앱 목록 조회 실패 → 오류. 설치 앱 목록은 120초 캐시, 체크리스트 시간 상한 180초 |
| `ios.screenshot` | ios | 기기, 주기, `keep`(20) | 기기 `ProductVersion` 이 17 이상 → 확인필요(`iOS 17 이상은 libimobiledevice screenshotr 미지원(personalized DDI + RSD 터널 필요) → pymobiledevice3 developer dvt screenshot 또는 수동 캡처`)를 1회 기록하고 항목 초기화 전까지 재시도 중단(경고 로그 1회); 16 이하는 `idevicescreenshot`(종료 코드·저장 메시지 확인) → `evidence_dir/screenshots/ios_<시각>_<n>.png`(최근 `keep` 장, `data.files`) → 확인필요(수동 확인); DDI 오류 문구에 버전 재확인이 17 이상이면 같은 중단 처리, 그 외 실패 → 오류(개발자 디스크 이미지·페어링 확인 안내) |

공통

| 플러그인 | 플랫폼 | 입력 | 판정 요약 |
|---|---|---|---|
| `source.grep` | android, ios | `source_dir`(또는 `root`) | `patterns` 정규식 일치를 `mode` 로 판정: `match_is_fail` → 취약, `match_is_review` → 확인필요, `match_is_pass` → 양호. 일치 없음은 `absent_status` 에 따름(fail/review 모드: `pass` 기본·`review`·`fail`, `absent_summary` 없으면 `pass_summary` 사용; pass 모드: `review` 기본·`fail`, `absent_summary` 필수). `max_files`(500,000) 초과 시 일부 점검임을 요약·증적에 표기하고 일치가 없으면 확인필요. 요약에 `→` 가 없으면 모드별 기본 판단 절을 덧붙임. 증적 발췌문의 시크릿 형태 값(API 키·토큰·`password=값`, 시크릿 변수에 할당된 리터럴)은 마스킹. 잘못된 `absent_status`·정규식 → 오류; `source_dir` 없음·`patterns` 비어 있음 → skip (`exts`, `exclude_dirs`, `exclude_prefixes`, `max_hits` 50) |
| `source.obfuscation` | android | `source_dir`(.smali/.java/.kt) | 앱 패키지 클래스(매니페스트 컴포넌트 제외)의 짧은 식별자(2자 이하) 비율 ≥ `threshold`(0.3) → 양호(난독화 적용 추정); 미만 → 취약; 앱 패키지 외 재배치 추정·표본 부족 → 확인필요 |
| `source.sdk_inventory` | android, ios | `source_dir`, `app_dir`/`ipa`, Podfile.lock·Package.resolved | 서드파티 SDK(패키지 그룹별 클래스 수)·프레임워크·CocoaPods/SwiftPM 의존성 목록 → 확인필요(정보); 항목 없음 → skip |
| `secrets.scan` | android, ios | `source_dir`, `apk`, `ipa`/`app_dir` | API 키·클라우드 자격증명·개인키·토큰 패턴과 고엔트로피 리터럴(`min_entropy` 3.5), APK 의 resources.arsc 문자열 → 취약; Firebase 공개 설정 식별자(google-services.json 의 Google API 키·Realtime Database URL)만 → 확인필요; 없음 → 양호; 파일 수 상한 도달 시 미탐지는 확인필요; 입력 없음 → skip; 압축 파일 열기 실패 → 오류 (`root`, `include_archives`, `max_hits`, `extra_patterns`) |
| `sca.osv` | android, ios | APK META-INF, gradle.lockfile/build.gradle(.kts), Podfile.lock, Package.resolved, `extra.sca_files` | OSV 등록 취약점 → 취약; 없음 → 양호; `offline: true`·네트워크 실패·조회 가능 생태계(Maven/SwiftURL) 없음 → 확인필요(인벤토리 첨부); 인벤토리 없음 → skip (`timeout` 20) |
| `net.tls_scan` | android, ios | `api_hosts`(또는 `hosts`) | TLS 1.0/1.1 협상 수락 또는 인증서 만료 30일 미만 → 취약; 전부 연결 실패 → 확인필요; 일부 연결 실패·인증서 검증 실패(가로채기 프록시 가능성)·레거시 프로브 미확인 → 확인필요; 모두 거부·유효 → 양호. `HTTPS_PROXY` 가 있으면 CONNECT 터널 경유(증적 표기) |

Frida 후킹 (`hook.*`; 후킹 서비스 `hooks.enabled: true`, 기기 플러그인으로 예약되며 후킹 서비스 도달 시 실행; 작성·태그는 docs/HOOKS.md)

| 플러그인 | 플랫폼 | 입력 | 판정 요약 |
|---|---|---|---|
| `hook.observe` | android, ios | 세션 버퍼의 이벤트 (`scripts`/`script` 로 지정한 내장·프로젝트 스크립트, `args` 는 스크립트 파라미터), `fail_tags`/`review_tags`/`pass_tags`/`fail_tags_unless`, `patterns`(`{regex, desc}`, api·인자·반환값)·`pattern_status`(fail), `other_status`(review·pass·ignore), `absent_status`(review)·`absent_summary`, `min_session_seconds`(120), `duration`, `keep`(30), `evidence_only`, `suspend_on`(우회 스크립트 이름·글롭), `summary_fail/summary_review/summary_pass`(자리표시자 `{n} {k} {u} {d} {s} {tags} {apis} {scripts}`) | 이벤트별 분류 — 항목 `verdict` > `finding` > `fail_tags`(세션 어디든 `fail_tags_unless` 가 있으면 review) > `patterns` > `review_tags` > `pass_tags` > `other_status` — 뒤 `fail > review > pass` 집계; 분류된 이벤트가 없으면 부착 `min_session_seconds` 이상·앱 이벤트 1건 이상일 때 `absent_status`, 아니면 `관찰 {s}초, 앱 이벤트 {n}건 → 세션 지속 후 재평가`; `evidence_only` 는 항상 확인필요; 미부착·빈 버퍼 → skip, 서비스 오류 → 오류, 우회 적용 중 → 확인필요(보류). 증적: 집계 머리줄, 복원 세션, `[hh:mm:ss] 복원 신규 api(args) → ret [tags] ×n`(`복원`·`신규` 는 해당할 때만) + 백트레이스, `증적 파일: hooks/<세션>/<스크립트>.jsonl` |
| `hook.probe` | android, ios | `script`(기본 `hook_detection_probe_<platform>`), `targets`(MASTG 민감 API 목록), `grace_seconds`(20), `delay_seconds`(120), `auto_load`(false), `keep` | 프로브 미적용 → 확인필요 `프로브 미적용 → xraygun hooks probe 또는 대시보드 프로브 실행 후 재평가 (…)`; `auto_load: true` 면 관측 스크립트 적용 완료·부착 `delay_seconds` 뒤 자동 적용; 적용 뒤 `grace_seconds` 안에 세션 종료(`process-terminated`) → 양호(`방어 대응 관측`), 콜백 데이터 수신(`finding{fail}`) → 취약(`런타임 무결성 검증 부재`, `flow.* 에서 부착 직후 서버 통보 요청 여부 확인` 병기), 대상 API 미호출 → 확인필요 |

프록시 트래픽 (`flow.*`; 트래픽 서비스 `traffic.enabled: true`, 호스트 측 플러그인; 공통 파라미터 `session`(current·latest·all·unsessioned·`cap-…`), `first_party_hosts`, `ignore_hosts`, `min_attribution`(0.6), `include_os_noise`, `keep`(30), `evidence_only`; 플로우 미수신·운영자 세션 없음 → skip, 선택 세션에 귀속 플로우 0건 → 확인필요 `세션 {id} 귀속 플로우 0건 → 기기 프록시 설정(xraygun proxy status)·프록시 도달성(xraygun proxy probe)·mitmdump 애드온 실행 여부 확인`; 증적 `[hh:mm:ss] {종류} {METHOD} {URL} → {상태} | … (귀속=…, 출처=…, 세션=…)`, `증적 파일: flows/flows.jsonl`, `data.flow_ids` 로 대시보드 트래픽 절 연결)

| 플러그인 | 플랫폼 | 입력 (공통 외) | 판정 요약 |
|---|---|---|---|
| `flow.cleartext` | android, ios | `include_websocket`(true), `include_non_http`(true), `allow_hosts_cleartext` | 앱 귀속 평문(http://, ws://, 비TLS TCP) → 취약 `앱 귀속 평문 트래픽 {n}건(…) → 동일 네트워크 공격자가 요청·응답 도청·변조`; 귀속 낮음 → 확인필요; 허용 목록 호스트만 → 확인필요(캡티브 포털 등 용도 확인); OCSP·CRL·인증서 배포 요청(ocsp.*/crl.* 호스트·PKI 배포 도메인, `application/ocsp-*`·`pkix-crl`·`pkix-cert` 콘텐츠, `.crl/.p7c/.p7b` 경로)은 설계상 평문이라 판정 제외(증적 `PKI 배포 평문 요청 {n}건 판정 제외 (…)`, `counts.pki`; `allow_hosts_cleartext` 불필요); 전부 TLS → 양호 |
| `flow.tls` | android, ios | `min_version`(TLSv1.2), `weak_ciphers`(정규식), `require_lowered`(true) | 최근 `--tls-floor-lowered` 세션 기준: 클라이언트 구간 TLS1.0/1.1 협상 → 취약; 하향 세션 없음 → 확인필요 `… mitmdump --set tls_version_client_min=TLS1 적용 후 재점검 (xraygun proxy addon-path --phase tls-floor)`; 서버 구간 레거시 TLS 는 별도 줄(앱 판정과 분리); 취약 암호군 → 확인필요; 하향 상태에서도 전부 TLS1.2 이상 → 양호; 협상 정보 0건 → 확인필요 |
| `flow.pinning` | android, ios (NETWORK-04/05/06 전용) | `ca_trust`(auto = 항목의 단계: NETWORK-04 none, NETWORK-05 user, NETWORK-06 system), `require_ca_trust_known`(true), `treat_third_party`(ignore·evidence), `pin_failure_patterns` | 1차 도메인별로 항목 단계의 세션을 읽어: 복호화 플로우 → 취약(`프록시 CA 미신뢰 상태에서 … 복호화 → 서버 인증서 검증 우회` / `사용자 저장소 CA 만 설치된 상태에서 … 복호화 → 사용자 설치 CA 신뢰` / `프록시 CA 시스템 신뢰 상태에서 … 복호화 → 피닝 미구현 또는 부적절 구현`; 하위 단계의 복호화는 상위 항목에 `상위 결함에 의한 파생`), 핸드셰이크 실패만 → 양호(`핸드셰이크 실패 {n}건, 복호화 0건 → 피닝 적용(견고성·우회 가능성 별도)` 등; `connection closed early` 만이면 확인필요, 비프록시 스택 확인), 혼재 → 확인필요, 미관측·귀속 낮음·우회 적용·프록시 미도달·`unknown` 신뢰·단계 세션 없음(`ca_trust={단계} 캡처 세션 없음 → xraygun flows session start --ca-trust … 후 앱 기능 수행`)·기기 신뢰 변경 세션만 존재 → 확인필요. 호스트 간 `fail > review > pass`, 1차 도메인 미지정 → 확인필요. `data.pinning_by_session` 에 단계별 결과 보존 |
| `flow.sensitive` | android, ios | `patterns`, `pii_markers`(기본 `traffic.pii_markers`), `fail_on_third_party`(false), `scan_responses`(true), `scan_binary` | 입력 마커가 평문/URL 쿼리로 전송 → 취약; 제3자 호스트로 마커 전송 → 취약(옵션); 개인정보·자격증명 패턴 전송 → 확인필요 `… → 스토어 Data Safety/Privacy Nutrition Label 선언과 대조, 미선언 항목은 취약`(바이너리 추출 일치는 확인필요 상한); 마커 설정 상태의 미검출 → 양호 `… → 전송 데이터 노출 없음(기능 범위 확인)`; 마커 미설정(`traffic.pii_markers` 비움) 상태의 미검출 → 확인필요 `입력 마커 미설정(traffic.pii_markers), 앱 귀속 플로우 {n}건에서 개인정보·자격증명 패턴 미검출 → 점검자 입력값의 전송 추적 불가, 마커 설정 후 재평가` |
| `flow.session` | android, ios | `token_params`(정규식), `jwt_max_age_hours`(24), `logout_paths`, `cookie_names` | URL 쿼리 토큰 → 취약; JWT alg=none·서명 없는 토큰 수락 → 취약; Basic 인증, 세션 쿠키 Secure/HttpOnly 누락·SameSite 미지정, JWT exp 부재·수명 초과, 인증 응답 `Cache-Control: no-store` 부재 → 확인필요; AUTH-08 은 로그아웃 이후 동일 토큰 2xx 재사용 → 확인필요(재전송 테스트로 확정); 이상 없음 → 양호; 인증 토큰 미관측 → 확인필요 |
| `flow.hosts` | android, ios | `tracker_list`(기본 `traffic.tracker_list`; 내장 목록 없음), `declared_domains`(기본 `ios.privacy_manifest` 결과), `consent_marker` | iOS PRIVACY-10: 추적 도메인 접속이 `NSPrivacyTrackingDomains` 에 미선언 → 취약, 전부 선언(또는 접속 없음) → 양호; 그 외 항목은 호스트 분류 요약(1차·제3자 SDK·미분류·IP 리터럴) → 확인필요; 동의 마커 이전 분석·광고 호스트 접속 → 확인필요 |
| `flow.update` | android, ios | `version_fields`, `response_fields`(정규식; 키 토큰 완전 일치), `absent_status`(review), `min_session_seconds`(120) | 요청 버전 필드 또는 버전·설정 경로와 함께 업데이트 응답 필드(또는 `version_check` 태그·iTunes lookup) 관측 → 양호 증적 `… → 업데이트 확인 통신 존재, 강제성은 응답 변조 후 재진입으로 확정`; 버전·설정 경로에 요청 필드만 → 확인필요 `버전 확인 요청 후보 {n}건(…; 요청 필드 …, 응답 필드 없음) → 버전 비교 응답 미관측, 강제 업데이트 응답 필드(response_fields) 확인 후 재평가`(일반 자원 경로의 요청 버전 필드는 집계 제외, `counts.version_candidates`); 미관측 → `absent_status`(세션이 기준보다 짧으면 `세션 지속 후 재평가`) |

## 9. 체크리스트 구조와 표준 매핑

- 원본은 `xraygun/checklists/parts/01_storage.yaml` … `08_privacy.yaml` 의 8개 조각이며 `python scripts/merge_checklist.py` 가
  `xraygun/checklists/mobile_masvs_ko.yaml` 로 병합한다. 항목 ID 는 `<CATEGORY>-NN`, 카테고리 안에서 MASVS 컨트롤 → MASWE ID 순으로 정렬한다.
- 항목 필드: `id, group, title, masvs, maswe[], mastg[], mtop10[], covers[], platform[], severity, method, tags[], description,
  howto, checks[], refs[]`. 로더는 `covers` 를 `covers:<코드>` 태그로 바꿔 `tags` 에 합친다. `checks[]` 원소는 플러그인 이름 문자열 또는
  `{name|check, params, interval, timeout}` 매핑이며 병합 체크리스트에는 278개 스펙(주기 89개 — 기기 `adb.*`·`ios.*` 24개,
  후킹 `hook.*` 48개, 트래픽 `flow.*` 17개 — 와 1회성 189개)이 있다.
- 표준 매핑: MASVS 컨트롤 1개(`masvs`), MASWE 1개 이상(`maswe`), MASTG v2 테스트 ID(`mastg`, deprecated v1 ID 제외), Mobile Top 10
  1개 이상(`mtop10`). Top 10 매핑 지침은 STORAGE→M9(+M1), CRYPTO→M10(+M1), AUTH→M3(+M1), NETWORK→M5, PLATFORM→M4/M8,
  CODE→M4/M2/M8, RESILIENCE→M7, PRIVACY→M6.
- 매핑 일관성: 항목이 인용한 MASTG 테스트의 공식 소속 MASWE(`xraygun/standards/mastg_tests.json`)는 항목 `maswe` 와 교집합을 가져야
  한다. 주제상 교차 참조하는 테스트는 소속 MASWE 를 `maswe` 에 함께 기재하고(항목 고유 MASWE 를 첫 번째로) description 에 근거를
  적는다. `refs` 는 `http://`/`https://` URL 만 허용한다. 두 규칙 모두 검증기가 오류로 보고한다.
- 플랫폼 상세 점검 코드(`covers`) 28개: `COMMON-01–10`(하드코딩 시크릿, 평문 저장, 로그·클립보드·스냅샷, 약한 암호, TLS·피닝,
  인증·세션, 입력 검증, SCA, 디버그 설정, 프라이버시 고지 일치), `AND-01–09`(매니페스트, NSC, Keystore, 컴포넌트 노출, FileProvider,
  WebView, Play Integrity, 루팅·에뮬레이터·난독화, targetSdk), `IOS-01–09`(Keychain 접근성, Data Protection, ATS, get-task-allow,
  URL Scheme/Universal Links, App Attest, Privacy Manifest, 백그라운드 스냅샷, 탈옥 탐지).
- 전체 항목 표(플러그인·주기·시간 상한 표기)와 커버리지 매트릭스(MASVS 컨트롤 → 항목, MASWE → 항목, Mobile Top 10 → 항목, 점검 코드 → 항목)는
  [docs/CHECKLIST.md](docs/CHECKLIST.md) 에 있으며 `python scripts/export_checklist.py` 로 다시 생성한다.
- 표준 인덱스(`xraygun/standards/maswe.json`, `mastg_tests.json`, `mastg_techniques.json`, `mastg_best_practices.json`)는 OWASP MASWE /
  MASTG 저장소의 프론트매터에서 만든 것이며 `xraygun standards` 와 UI 의 표준 매핑 링크(제목·URL)에 쓰인다. 카테고리별 요약은
  `docs/standards/MASVS-<CAT>.md`.

## 10. 체크리스트 확장 방법

### 10.1 항목 추가

해당 카테고리 조각(`xraygun/checklists/parts/NN_<category>.yaml`)의 `items` 에 추가한다.

```yaml
  - id: NETWORK-07
    group: NETWORK
    title: WebSocket 평문(ws://) 연결 사용
    masvs: MASVS-NETWORK-1
    maswe: [MASWE-0026]                  # 인용한 MASTG-TEST-0235 의 소속 MASWE 와 교집합 필요
    mastg: [MASTG-TEST-0235]
    mtop10: [M5]
    covers: [COMMON-05]
    platform: [android, ios]
    severity: high
    method: hybrid
    description: >
      앱이 WebSocket 연결에 TLS 가 없는 ws:// 스킴을 사용하는 약점. 전송 구간에서 메시지 도청·변조가 가능함.
    howto: |
      [공통] 프록시(Burp)로 WebSocket 핸드셰이크를 가로채 스킴과 TLS 적용 여부를 확인. 소스의 ws:// 리터럴 사용처 확인.
    checks:
      - name: source.grep
        params:
          mode: match_is_fail
          fail_summary: 평문 WebSocket(ws://) 연결 리터럴 → 전송 구간 도청·변조 가능
          pass_summary: ws:// 리터럴 없음 → 런타임 연결 스킴은 프록시로 확인
          patterns:
            - {regex: '"ws://[^"]+"', desc: 평문 WebSocket URL}
      - name: ios.binary_strings
        params:
          mode: match_is_fail
          scope: main                    # 주 실행파일만 (네트워크 프레임워크 내부 문자열 제외)
          fail_summary: 평문 WebSocket(ws://) 연결 문자열 → 전송 구간 도청·변조 가능
          pass_summary: 주 실행파일에 ws:// 문자열 없음 → 런타임 연결 스킴은 프록시로 확인
          patterns:
            - {regex: 'ws://[A-Za-z0-9.-]+', desc: 평문 WebSocket URL}
      - name: adb.proxy_settings
        interval: 120                    # 주기(초): 실행 완료 시점 + interval 에 재예약 (최소 간격)
        timeout: 60                      # 1회 실행 상한(초, 5–3600, 생략 시 120)
    refs: [https://mas.owasp.org/MASWE/MASVS-NETWORK/MASWE-0026/]
```

위 항목을 `04_network.yaml` 에 덧붙인 뒤 `python scripts/validate_checklist.py --part xraygun/checklists/parts/04_network.yaml` 이
`검증 통과` 를 출력해야 한다 (MASWE 를 `MASWE-0050` 으로 잘못 적거나 `pass_summary` 를 빼면 검증기가 오류로 보고한다).

규칙 (docs/SPEC.md 4절)

- `method: auto` 는 `checks` 필수, `manual` 은 `checks` 없이 `howto`(40자 이상) 필수, `hybrid` 는 둘 다. `checks` 가 있는 `manual`
  항목은 로더가 `hybrid` 로 취급하지만 검증기는 오류로 보고하므로 `hybrid` 로 적는다. 기기 속성에 따라 자동 점검이 확인필요를 돌려줄 수
  있는 항목(예: RESILIENCE-15 — userdebug/eng 빌드·에뮬레이터의 jdwp 노출)은 `auto` 대신 `hybrid` 로 두고 `howto` 에 점검자가 확정하는
  기준(DEBUGGABLE 플래그·매니페스트)을 적는다. 자동 점검이 환경 제약으로 중단되는 경우(PLATFORM-14 의 iOS 17 이상, RESILIENCE-16 의
  WebView 화면 표시 전제)는 `howto` 에 대안 절차를 적는다.
- 심각도 기준: `high` = 민감정보 직접 노출, 인증·인가 우회, 통신 보호 부재, 디버그/백업 허용, 원격 코드·명령 실행; `medium` = 보호
  메커니즘 부재(난독화·탐지·피닝), 설정 미흡, 과다 권한; `low` = 모범사례 미준수·정보 노출 가능성; `info` = 인벤토리·환경 정보.
- `interval`(초, 5 이상): 로그·클립보드·화면·탐지 상태 모니터링 5–30, 기기 상태 점검 30–120, 정적 분석은 생략(1회). 값은 실행 완료
  시점부터의 최소 간격이다. 플러그인의 `platforms` 가 대상 플랫폼을 포함하지 않는 스펙은 예약되지 않으므로 `[android, ios]` 항목에
  플랫폼별 주기 스펙을 함께 두어도 타 플랫폼에서 공회전하지 않는다.
- `timeout`(초, 정수 5–3600, 생략 시 120): 플러그인 1회 실행 상한. 백엔드 호출 상한의 합(adb shell 20초, 데이터 디렉터리 40초, 파일
  읽기 120초, ideviceinstaller 60초 등)보다 크게 잡는다. 여러 DB 와 WAL 을 읽는 `adb.sqlite_scan`(300), find 와 외부 저장소 ls 를 수행하는
  `adb.file_permissions`(180), 설치 앱 전체를 조회하는 `ios.jailbreak_detection`(180)에 명시되어 있다. 검증기는 범위(5–3600)를, 로더는
  하한(5)을 검사하며 bool·비정수·5 미만은 로드 오류(`<ID>: <플러그인>: timeout 은 5 이상의 정수(초): ...`).
- check 매핑의 키는 `name`(또는 `check`), `params`, `interval`, `timeout` 만 허용한다 (오타 방지, 검증기 오류).
- 문자열 규칙: 한국어 전문 용어, 명사형 종결, 이모지·감탄문·구어체 금지, 판정 문구는 `<관찰 사실> → <영향/판단>`, 영문 식별자는 원문 유지. 검증기는 `title`·`description`·`howto`·모든 요약 문구·패턴 `desc` 에서 느낌표·물결표(전각 문자 포함)·`→` 외의 화살표 기호(ASCII 조합 포함)·서술형 종결(합니다체·해요체)·금지 단어(AI·인공지능·스마트)를 오류로 처리하며 범위는 `5–3600` 처럼 `–` 로 쓴다.
- 후킹·트래픽 스펙: 항목당 `hook.observe` 1개(여러 스크립트는 `scripts:` 목록, `builtin:` 접두 허용), `hook.probe` 최대 1개, `flow.*` 는 이름별 1개 (결과가 스펙 이름으로
  저장되므로 같은 이름이 둘이면 검증기 오류). `interval`·`timeout` 은 필수이며 `hook.*` 는 `interval` 15–30·`timeout` 30 이하, `flow.*` 는 `interval` 20–60·
  `timeout` 60 이하(내장 체크리스트 값: `hook.*` 15·20·30초와 30초, `flow.*` 20·30초와 60초)다. `summary_*`/`absent_summary` 는 `→` 를 포함하고 자리표시자는
  `{n} {k} {u} {d} {s} {tags} {apis} {scripts}` 만 쓴다. 내장 스크립트 이름은 카탈로그에 있어야 하고(프로젝트 스크립트 이름은 검증기 `--scripts-dir hooks`),
  `fail_tags` 등의 태그는 지정한 내장 스크립트의 고정 태그 어휘(docs/HOOKS.md 17절)와 공통 태그(`sensitive`, `raw`, `unsupported`) 안이어야 한다. 우회(`bypass_*`)
  스크립트는 `scripts` 에 둘 수 없고 `suspend_on` 으로 판정 보류만 지정한다(설계 결정 D1). `flow.pinning` 은 NETWORK-04/05/06 에만 둔다. 양 플랫폼 항목은 두 플랫폼의 스크립트를 함께 적고(플러그인이 대상 플랫폼 외 스크립트를 조용히 버림),
  남는 스크립트가 없으면 그 행은 skip `{플랫폼} 대상 스크립트 없음 (스펙 scripts: …) → {플랫폼} 는 howto 의 수동 절차로 점검` 이 되며 다른 스펙 결과가 있으면 항목 집계에는 영향이 없다
  (내장 체크리스트의 STORAGE-03·PLATFORM-12·PLATFORM-15·PLATFORM-16·CODE-12 는 iOS 용 내장 스크립트가 없어(Android 전용 API 또는 미제공) Android 스크립트만 지정되어
  iOS 대상에서 이 행이 보임 → 그 항목 howto 의 iOS 수동 단계로 점검하거나 `hooks/` 에 iOS 스크립트를 두고 머리말 `items` 로 연결; 존재하지 않는 참조만 `오류`). 판정이 다른 점검에 있는 항목은 `evidence_only: true` 로 증적만 남긴다. 태그 분류 순서는 `fail_tags` → `patterns` → `review_tags` → `pass_tags` → `other_status` 이므로 스크립트가
  모든 이벤트에 붙이는 기본 태그(`biometric_android` 의 `biometric`, `webview_urlloading_android` 의 `url-handler`, `notifications_android` 의 `notification`,
  `keychain_access_ios` 기록의 `keychain`)를 `pass_tags` 를 쓰는 스펙의 `review_tags`·`fail_tags` 에 두지 않고, 조회·등록·설정처럼 판정 근거가 아닌 이벤트는
  `other_status: ignore` 로 제외한다(요약의 `{k}` 에 섞이지 않음, 근거가 없으면 `absent_status`). 같은 키의 스펙 `args` 는 `hooks.params` 를 덮어쓰므로 스크립트 머리말
  기본값과 같은 `args` 는 두지 않는다. 스펙 태그를 내는 스크립트가 머리말 `items` 로 그 항목에 연결되어 있으면 플랫폼마다 `scripts` 에 모두 적는다(`items` 없이 송신되는 이벤트는 스펙이 지정한 스크립트의 것만 행에 닿음: `logging_android` 의 verbose 이벤트는 STORAGE-07·RESILIENCE-13 두 스펙이 함께 지정,
  빠진 플랫폼은 검증기 경고 `scripts 에 없음`). 파라미터 전체는 8절 표와 `scripts/validate_checklist.py` 의 `PLUGIN_PARAM_KEYS`.

```yaml
    checks:
      - name: hook.observe
        interval: 30
        timeout: 30
        params:
          scripts: [storage_writes_android, storage_writes_ios]
          fail_tags: [plaintext-sensitive]
          review_tags: [plaintext]
          pass_tags: [encrypted-prefs, encrypted-store]
          other_status: review
          absent_status: review
          suspend_on: [bypass_root_*]
          summary_fail: 민감 키 평문 저장 호출 {k}건 ({apis}) → 기기 접근 시 자격증명·개인정보 직접 노출
          summary_review: 저장 호출 {n}건 관측 (판정 보류 {k}건; {tags}) → 저장 값 암호화 여부 수동 확인
          summary_pass: 저장 호출 {n}건 전부 암호화 저장소 경유 → 관측 범위 내 평문 저장 없음
      - name: flow.session
        interval: 30
        timeout: 60
        params:
          session: current
          jwt_max_age_hours: 24
```

### 10.2 패턴과 플러그인 파라미터 작성

- `patterns` 원소는 `{regex, desc, flags?}` 이며 `flags: i` 는 대소문자 무시. 정규식은 YAML 작은따옴표 문자열로 써서 백슬래시를 그대로 둔다.
- `mode`: `match_is_fail`(일치 → 취약, `fail_summary`), `match_is_review`(일치 → 확인필요, `fail_summary`), `match_is_pass`(보호 구현
  흔적 → 양호, `pass_summary`). 미일치 처리는 `absent_status`/`absent_summary` 로 정한다 — fail/review 모드: `pass`(기본)·`review`·`fail`,
  `absent_summary` 가 없으면 `pass_summary` 사용; pass 모드: `review`(기본)·`fail`, `absent_summary` 필수. `source.grep` 과
  `ios.binary_strings` 모두 모든 모드에서 `absent_status` 를 반영하므로, 흔적이 있어도 약점 부재를 증명하지 못하는 항목
  (STORAGE-09·AUTH-07·AUTH-09)은 소스·바이너리 점검 모두 `match_is_review` + `absent_status: review` 로 일치·미일치를 확인필요로 둔다
  (조각 YAML 의 주석 참조).
- 요약 문구 규칙(검증기 오류): fail/review 모드는 `fail_summary`(그대로 출력)와 `pass_summary` 를 모두 적고 둘 다 `<관찰 사실> → <영향/판단>`
  형식으로 `→` 를 포함한다. pass 모드의 `pass_summary` 는 관찰 사실만 쓰고 `→` 를 넣지 않는다(플러그인이 건수와 판단 절을 덧붙임).
  `absent_summary` 는 모드와 무관하게 `→` 를 포함한다. 플러그인은 `→` 가 없는 요약에 모드별 기본 판단 절(예: `사용 문맥·영향 수동 확인`)을
  덧붙이지만, YAML 자체가 규칙을 만족해야 검증을 통과한다.
- `exts`(기본: .java .kt .smali .xml .js .ts .swift .m .h .plist .json .properties .gradle 등), `exclude_dirs`(기본 제외 `.git build
  node_modules .gradle .idea __pycache__` 에 추가, 트리 어디서나 같은 이름의 디렉터리 제외), `exclude_prefixes`(루트 기준 POSIX 경로 접두사,
  예: `kotlin`, `kotlinx`, `sources/kotlin` — 해당 경로와 그 하위 전체 제외), `root`(source_dir 대신 다른 디렉터리), `max_hits`(증적 줄
  상한, 기본 50), `max_files`(점검 파일 수 상한, 기본 500,000; 초과 시 일부 점검임을 요약·증적에 표기하고 일치가 없으면 확인필요).
  `ios.binary_strings` 는 `scope: all`(기본, 주 실행파일 + Frameworks + 앱 확장 바이너리) 또는 `main`(주 실행파일만; 피닝·생체 인증 SDK
  프레임워크 내부 심볼을 앱 구현으로 세지 않을 때)을 받는다.
- 한 줄은 먼저 일치한 패턴 하나로만 집계되며 증적은 `[설명] 상대경로:줄번호: 내용` 형식으로 남는다(발췌문의 API 키·토큰·`password=값` 과
  시크릿 변수에 할당된 리터럴은 마스킹, 식별자·설정 키 이름은 유지). `ios.binary_strings` 의 증적은 같은 형식의
  `[설명] <바이너리>: <발췌>`(시크릿 형태 값은 마스킹) 이고 마지막 줄에 `범위: 메인 실행 파일 (...)` 또는 `범위: 전체 바이너리 N개 (...)` 를
  적는다. 판정 문구와 증적에 쓰는 화살표는 `→` 뿐이다. 라이브러리 코드 오탐을 줄이려면 민감 키 이름을 한정하고 `exclude_dirs` 에 `okhttp3,
  androidx, google` 등 라이브러리 패키지 디렉터리를, jadx 출력의 kotlin 표준 라이브러리는 `exclude_prefixes` 에 둔다. 디렉터리 이름 `kotlin` 을
  `exclude_dirs` 에 넣으면 `app/src/main/kotlin` 같은 Gradle 소스 루트까지 제외된다 (기존 항목의 `STORAGE-01` 패턴 참조).
- 형식이 정해진 플러그인 파라미터: `manifest.permissions` 의 `extra_dangerous` 는 비어 있지 않은 문자열 목록(`android.permission.` 접두
  생략 가능), `adb.sqlite_scan` 의 `include_wal` 과 `adb.flag_secure` 의 `strict_windows` 는 YAML 불리언(`true|false`; `"yes"`·`1`·`null` 은
  오류), `adb.webview_debug` 는 params 를 받지 않고 `interval` 만 지정한다. 허용 키 전체는 `scripts/validate_checklist.py` 의 `PLUGIN_PARAM_KEYS`.

### 10.3 검증과 병합

```bash
python scripts/validate_checklist.py --part xraygun/checklists/parts/04_network.yaml   # 조각 검증 (카테고리 MASWE 커버리지 포함)
python scripts/merge_checklist.py                                                      # mobile_masvs_ko.yaml 생성
python scripts/validate_checklist.py xraygun/checklists/mobile_masvs_ko.yaml           # 전체 검증 (MASWE 78·MASVS 24·점검 코드 28 커버)
python scripts/validate_checklist.py --part --scripts-dir hooks xraygun/checklists/parts/01_storage.yaml  # 프로젝트 hooks/ 스크립트 이름 참조 허용
python scripts/export_checklist.py                                                     # docs/CHECKLIST.md 재생성
python scripts/export_checklist.py --check                                             # 문서 최신 여부만 확인 (CI)
pytest -q -p no:cacheprovider
```

검증 스크립트는 ID 형식, 필수 필드, 표준 ID 존재 여부(MASWE/MASTG 인덱스 대조, deprecated 경고), 인용한 MASTG 테스트의 소속 MASWE 가
항목 `maswe` 에 포함되는지(교차 참조 일관성), `refs` 의 `http://`/`https://` 스킴, 플러그인 등록 여부와 `params` 키 허용 목록
(`source.grep`: `max_files`·`exclude_prefixes` 포함, `ios.binary_strings`: `scope` 포함), 값 범위(`absent_status` 는 fail/review 모드
`pass|review|fail`·pass 모드 `review|fail`, `scope` 는 `all|main`, `max_files`·`max_hits` 는 1 이상 정수, `exts`·`exclude_dirs`·
`exclude_prefixes` 는 문자열 목록, `include_wal`·`strict_windows` 는 불리언, `extra_dangerous` 는 문자열 목록), 요약 문구의 `→` 규칙(10.2절),
정규식 컴파일, check 매핑의 키 집합, `interval`(5 이상 정수), `timeout`(5–3600 정수), `covers` 코드, 이모지·금지 표현을 검사하며 오류가 있으면
종료 코드 1 을 돌려준다. 전체 모드는 MASWE 78·MASVS 24·점검 코드 28 커버리지를, `--part` 모드는 해당 카테고리의 MASWE·MASVS 커버리지를 함께
검사한다. 별도 체크리스트 파일을 만들었다면 `xraygun.yaml` 의 `checklist` 에 경로를 지정하거나 `xraygun items --checklist 경로` 로 확인한다.

## 11. 플러그인 작성 방법

### 11.1 점검 플러그인 (Python)

플러그인은 `xraygun/checks/` 아래 모듈에서 `@register("이름", "설명", (플랫폼...))` 로 등록하는 함수 `fn(ctx: CheckContext, params: dict)`
이며 `CheckResult` 를 돌려준다. 체크리스트의 `checks[].name` 이 이 이름을 가리킨다. `platforms` 는 스케줄러의
플랫폼 필터에 쓰이므로 정확히 적는다 (대상 플랫폼을 포함하지 않는 스펙은 예약되지 않음).

```python
# xraygun/checks/android_custom.py
"""adb.dev_options: 개발자 옵션 활성 여부 (점검 환경 기록)."""
from __future__ import annotations

from .adb import AdbError, resolve_user
from .base import CheckContext, errored, passed, register, review, skipped


@register("adb.dev_options", "기기의 개발자 옵션(development_settings_enabled) 활성 여부", ("android",))
def dev_options(ctx: CheckContext, params: dict):
    if ctx.target.platform != "android" or ctx.adb is None:
        return skipped("Android 대상에서만 수행")                     # 전제 조건 미충족 → skip
    user, user_note = resolve_user(ctx, ctx.adb)                      # target.extra.user 또는 설치 사용자 탐지 (상태에 캐시)
    try:
        value = ctx.adb.shell(f"settings --user {user} get global development_settings_enabled").strip()
    except AdbError as e:
        return errored(f"settings 조회 실패: {e}")                    # 도구·기기 오류 → error
    if ctx.cancelled():                                              # 시간 초과·종료 시 엔진이 세우는 협조 중단 신호
        return errored("엔진 중단 요청으로 조기 종료 → 재점검")
    ctx.state["polls"] = ctx.state.get("polls", 0) + 1               # (항목, 플러그인)별 영속 상태 (JSON 값은 state.json 에 저장)
    evidence = [f"Android 사용자 {user_note}", f"development_settings_enabled={value or '?'}", f"조회 {ctx.state['polls']}회"]
    if value == "1":
        return review("개발자 옵션 활성 → 점검용 기기 설정, 운영 기기 조건과 차이 기록", evidence, enabled=True)
    if value in ("0", "null", ""):
        return passed("개발자 옵션 비활성 → 일반 사용자 기기 조건", evidence, enabled=False)
    return review(f"개발자 옵션 값 해석 불가({value}) → 수동 확인", evidence)
```

- 등록 모듈은 `xraygun/checks/__init__.py` 의 선택 모듈 목록(`for _mod in ("android_extra", "ios_static", ...)`)에 이름을 추가하거나
  직접 import 해야 레지스트리에 올라간다. `xraygun checks` 에 나타나면 체크리스트에서 사용할 수 있다. 이름이 `adb.` 로 시작하거나
  `ios_dynamic` 모듈의 `ios.*` 이면 기기 플러그인으로 분류되어(`checks.base.is_device_check`) 기기 연결 해제 중 실행이 보류된다.
- `ctx.target`(Target), `ctx.item`(CheckItem), `ctx.state`(항목·플러그인별로 유지되는 dict — logcat 커서, 누적 건수 등. JSON 직렬화 가능한
  값은 `state.json` 의 `plugin_state` 에 저장되어 재시작 후 복원되고, 객체·집합은 프로세스 안에서만 유지되며, `pending` 초기화 시 비워짐),
  `ctx.adb`(`checks.adb.Adb` 또는 `DemoAdb`: `shell`, `run`, `exec_out`, `logcat`, `jdwp`), `ctx.ios`(`checks.ios.Ios` 또는 `DemoIos`: `info`,
  `installed_apps`, `syslog_sample`, `screenshot`), `ctx.evidence_dir`, `ctx.log(msg, level)`(엔진이 항목 ID 를 바인딩해 로그 패널에서
  항목으로 이동 가능), `ctx.cancel_event`/`ctx.cancelled()`(시간 초과·종료 시 엔진이 세우는 협조 중단 신호 — 스레드는 강제 종료되지
  않으므로 긴 반복·대기를 수행하는 플러그인은 주기적으로 확인해 조기 반환).
- 결과 헬퍼: `passed / failed / review / skipped / errored(summary, evidence, **data)`. 전제 조건 미충족은 `skipped`, 도구·기기 오류는
  `errored`, 접근 불가로 판단할 수 없으면 `review`. 요약은 `<관찰> → <영향>` 형식, 증적은 사람이 읽는 한 줄 문자열 목록이며 민감값은
  `checks.base.mask()` 로 가린다. 결과 `ts` 는 엔진이 실행 완료 시각으로 채운다.
- `evidence_dir` 아래에 파일을 남기면 `data["files"]` 에 evidence_dir 기준 상대 경로(POSIX 구분자) 목록을 담는다. 엔진이 항목 페이로드
  `files[{check, path, url}]`(url = `/evidence/<경로>`)로 노출하고 대시보드·TUI·`client.evidence(path)` 가 이를 쓴다. 그 외 `data` 값은
  JSON 직렬화 가능해야 상태 파일에 보존된다(불가 값은 문자열화).
- 공통 유틸: `checks.adb.scan_sensitive(text, patterns)`, `SENSITIVE_PATTERNS`, `resolve_user(ctx, adb)`, `data_dir(pkg, user)`,
  `run_in_data_dir(adb, pkg, script, user=)`, `read_data_file(adb, pkg, how, rel_path, max_bytes=, user=)` + `read_failure_text(data)`,
  `app_pid(adb, pkg, user)`, `app_pids`, `checks.source_grep.iter_files / grep_dir`, `checks.ios_static.resolve_bundle(ctx)`(앱 확장은
  `bundle.extensions`), `checks.ios.filter_syslog(text, process)`.
- 표현 보조: `checks.base.ensure_judgement(summary, default)` 는 `→` 가 없는 요약에 기본 판단 절을 덧붙인다(기존 화살표는 중복하지 않음).
  `checks.base.mask(value, keep=4)` 는 길이를 유지한 채 양끝 k 자만 남기며 k 는 6자 이하 0, 8자 이하 1, 12자 이하 2, 그 이상
  `min(keep, len // 4)`. 누적 카운터(logcat·syslog·클립보드)는 `checks.adb.since_line(ctx.state)` 를 첫 증적 줄(`집계 시작 <시각>`)로 두어
  누적 수치의 기준 시점을 식별하게 한다 (항목 초기화 시 플러그인 상태가 비워져 집계가 다시 시작).
- 플러그인은 워커 스레드에서 실행되므로(`asyncio.to_thread`, 동시 `engine.max_parallel` 개) 블로킹 I/O 를 써도 되지만 외부 명령에는
  timeout 을 두고, 전체 실행이 체크리스트 `timeout`(기본 120초) 안에 끝나도록 분할한다. 초과하면 결과가 `오류` 로 대체되고 슬롯이
  해제되지만 스레드는 반환할 때까지 백그라운드에서 돈다.
- 체크리스트 `params` 에 새 키를 쓰면 `scripts/validate_checklist.py` 의 `PLUGIN_PARAM_KEYS` 에 허용 키를 등록하고(새 플러그인 이름은
  `ROSTER` 에도 추가; 불리언·목록 형식은 `BOOL_PARAMS`·`STR_LIST_PARAMS`), 데모 백엔드(`checks/demo.py` 의 `DemoAdb`, `checks/ios.py` 의
  `DemoIos`)가 해당 명령에 실기기와 같은 형식으로 응답하도록 보강한 뒤 `tests/` 에 단위 테스트를 추가한다. 실기기에서 확인한 결함은
  시뮬레이션 백엔드(DemoAdb/DemoIos, 테스트의 FakeAdb/StubIos, 가짜 idevice*·apktool·jadx 셸 스크립트)가 그 출력 형식을 재현해야
  회귀 테스트로 고정된다.

### 11.2 후킹 스크립트 작성

후킹 스크립트는 Python 플러그인이 아니라 `hooks/` 의 Frida JavaScript 파일이며, 판정은 내장 `hook.observe` 플러그인이 스크립트의 메시지로 수행한다. 전체 안내는
[docs/HOOKS.md](docs/HOOKS.md) 참조. 요약:

- 머리말 `// @xraygun 키: 값` (첫 40줄): `name`, `platforms`, `mode`(observe·probe·technique·custom), `items`, `tests`, `autorun`, `run_last`, `priority`, `bridges`, `params`,
  `frida`, `description`, `version`, `author`, `timeout`. 머리말 없는 파일은 `mode=custom, bridges=auto` 로 받아들인다.
- 송신은 프리루드 `xr.*` 만: `xr.evidence(api, args, {ret, tags, test, items, backtrace})`, `xr.finding(status, summary)`(probe/custom/technique), `xr.verdict(item, status, summary)`
  (custom, 머리말 `items` 의 항목만), `xr.log(level, msg)`, `xr.file(name, mime, buf)`, `xr.progress(phase, {hooked, failed, detail})`. 훅 헬퍼 `xr.javaUse`, `xr.hookAll`(원본 실행 뒤
  관측, 반환값 불변), `xr.objcHook`, `xr.cHook`; 보조 `xr.str`(256자 절단 + 마스킹), `xr.ratelimit`, `xr.once`, `xr.bt`, `xr.hash`, `xr.objcStr`, `xr.params`, `xr.stage`, `xr.platform`.
- 메시지 규약 `xraygun.hook/1`(종류 `hello evidence finding verdict log file progress`)의 상한을 넘거나 필드가 빠지면 `counts.invalid` 로 세고 저장하지 않는다. 모든 문자열은 호스트에서
  다시 마스킹된다(프로젝트 민감 패턴 + 이메일·UUID·ANDROID_ID·카드번호, `traffic.pii_markers` 는 `<marker:k>`).
- Frida 17 API 만 쓴다: `Process.getModuleByName(mod).getExportByName(name)`·`Module.findGlobalExportByName(name)`, NativePointer 읽기 메서드(`p.readU32()`), 배열 반환 열거.
  `Java`/`ObjC`/`Swift` 전역은 호스트가 브리지(`hooks.bridges`)로 제공한다. `recv().wait()` 는 쓰지 않는다. `xraygun hooks lint` 가 16 전용 API 와 GumJS 미지원 전역을 경고한다.
- `xraygun hooks new NAME --template basic|java-method|objc-method|native-export` 로 골격을 만들고 `xraygun hooks lint` → `xraygun hooks run --duration 60` 으로 검증한다.
- 우회(technique) 스크립트 정책: 내장 우회 스크립트는 제공하지 않는다. 점검자가 저장한 `mode: technique` 스크립트(머리말 없는 외부 조각은 `mode: custom` 으로
  받아들이므로 우회 동작이면 머리말로 선언)는 `xraygun hooks load NAME`·대시보드 `스크립트 적용…` 으로만 적용되고 항상 마지막에 적용되며 재부착 시 자동으로 다시
  적용되지 않는다. 적용 중에는 이름이 `bypass_active` 에 들어가고 (a) `hook.observe` 스펙의 `suspend_on`(정확한 이름 또는 `bypass_root_*` 같은 글롭)과 일치하거나
  (b) 그 스크립트의 머리말 `items` 가 지목한 항목의 행은 `확인필요`(판정 보류)가 된다. `flow.pinning` 은 이름이 `bypass_pinning_*`·`*unpinning*`·`*pinning*`·`*ssl*`
  과 일치하거나 머리말 `items` 가 NETWORK-04/05/06 을 지목하면 보류되고 그 구간의 복호화 플로우는 피닝 부재 근거에서 빠진다. 머리말 `timeout` 이 있으면 그 시간 뒤
  자동 해제되고, 적용 구간은 리포트 `## 후킹 관찰` 의 `우회 스크립트 적용 구간` 과 캡처 세션 표의 `우회 스크립트` 열에 남는다 (docs/HOOKS.md 5절).

### 11.3 저장 스크립트 자동 사용

1. `hooks/` 에 `*.js` 를 두고 머리말에 `autorun: true`(observe/custom 기본값)와 `items: STORAGE-01` 같은 항목을 적는다.
2. `xraygun hooks lint` 로 검증한다 (서비스 시작·적용 직전에도 같은 검사가 실행되고 오류 스크립트는 적용되지 않는다).
3. `xraygun serve` 를 시작하면 엔진이 머리말 `items` 의 항목에 `hook.observe` 스펙(`scripts: [이름]`, `absent_status: review`, 30초 주기)을 자동 연결하고
   (`사용자 스크립트 자동 연결: {script} → {item} (hook.observe)`; `hooks.autobind: false` 로 끔) 부착 시 스크립트를 적용한다. 이미 `hook.observe` 스펙이 있는 항목이면 그 스펙의
   `scripts` 목록에 추가된다(`… (hook.observe, 기존 스펙에 추가)`). 대상은 프로젝트의 observe·custom 모드 스크립트이며(probe·technique 의 `items` 는 보류·라우팅
   용도), 체크리스트에 없는 ID 는 `알 수 없는 항목 ID: {id} ({script}) → 머리말 items 확인` 경고 1회, 해당없음 항목은 건너뛴다. 연결은 메모리에서만 이뤄지고
   체크리스트 파일은 바뀌지 않으며 `method: manual` 항목은 그 세션 동안 `hybrid` 로 표시된다.
4. 행 판정은 스크립트 `verdict`/`finding` 상태와 `evidence` 태그 분류(YAML 의 `fail_tags` 등 규칙) 결과를 합친 최악값이며, 더 나은 `verdict` 는 증적 줄 `스크립트 판정(…) → 관측 증적(…)이 우선` 로만 남는다 (설계 결정 B66). 실행 중 파일을 고치면 `stale` 로 표시되고 `xraygun hooks load NAME`
   (재적용) 또는 `xraygun hooks restart` 로 반영한다.
5. 서버 없이 확인하려면 `xraygun hooks run --script 이름 --duration 60` 으로 부착·관찰·요약 표를 본다. 증적은 `evidence_dir/hooks/<세션>/<이름>.jsonl` 과 대시보드 `/evidence/` 경로.

## 12. 리포트 형식

Markdown (`xraygun report`, `GET /api/report.md`, 대시보드 "리포트(.md)")

1. 제목 `<프로젝트명> - 점검 결과`, 체크리스트 이름·버전, 대상(플랫폼/패키지), 백엔드, 기기 연결 상태(`연결됨/연결 해제 (사유, 시각 부터)`),
   생성 시각, 표준 버전.
2. `## 점검 환경`: 시작·재연결 시 수집한 `adb.device_info`/`ios.device_info` 요약(수집 시각, 백엔드)과 증적 최대 40줄(모델·OS·빌드 유형·
   앱 프로세스·Android 사용자 또는 iOS 기기 유형·버전·패스코드 여부·앱 버전).
3. `## 아티팩트`: 파일(존재 여부·종류), sha256, 크기, 버전(versionCode)·출처(manifest / Info.plist / artifact.json), 수정·수집 시각, 패키지,
   서명자(SHA-256·DN·서명 스킴, `xraygun pull` + apksigner), minSdk/targetSdk/debuggable, 참고(불일치·파일 없음 등).
4. `## 후킹 관찰` (후킹 서비스가 있을 때): 세션(id, 기기·OS, 모드, 부착·종료 시각, 재부착 횟수), 상태, Frida 호스트·기기 버전(일치 여부)·런타임, 스크립트 수(관측·프로브·우회·사용자)와
   표(스크립트 · 출처 · 모드 · 상태 · 이벤트 · 오류 · 연결 항목), 우회 스크립트 적용 구간, 세션 종료 이력(사유·크래시 요약·보고 파일), 복원 세션, 기기·호스트 시각 차이,
   증적 디렉터리(`hooks/<세션>/`, jsonl·파일 수).
5. `## 트래픽 요약` (트래픽 서비스가 있을 때): 캡처 세션 표(세션 · 앱 · 기기 · 프록시 · 전송 · CA 신뢰 · TLS 하한 하향 · 기기 신뢰 변경 · 우회 스크립트 · 후킹 세션 · 플로우 · TLS 실패 · 마커 ·
   시작 · 종료 (사유); 마커는 `consent 20:19:54; phase 로그인 20:21:00` 형식), 플로우 종류별·귀속별 건수, 호스트 인벤토리(호스트 · 분류 · 건수 · 복호화 · 핸드셰이크 실패 · 평문 · 민감 · 최초 · 최근; 상위 30, 1차 도메인 우선),
   `피닝 평가` 제목 줄과 1차 도메인별 하위 항목(NETWORK-04/05/06 각 항목이 평가한 세션과 결과), 집계(평문·민감 패턴·URL 토큰·레거시 TLS·귀속 불확실 제외), 가져오기 기록, 마스킹 수준,
   증적(`flows/flows.jsonl`).
6. `## 요약`: 양호·취약·확인필요·미점검·해당없음·오류 건수와 진행률 표, 심각도 `상` 취약 건수.
7. `## 분류별 현황`: 그룹별 적용 항목·판정완료·취약·확인필요.
8. `## 항목별 결과`: 그룹별 표 — ID, 항목, 심각도, 방식, 상태, MASVS, MASWE, MASTG, Top10, 비고.
9. `## 취약/확인필요 항목 상세`: 항목마다 설명, 판정자·시각(마지막 자동 실행 시각이 다르면 `(최근 실행 …)` 병기), 비고, 자동 점검 요약(비고와 다를 때), 수동 판정 고정 여부, 표준 매핑
   (URL 링크와 제목), 이력(판정 확정·비고 변경 최근 10건: 시각, 판정자, 종류, 상태, 비고), 수동 지정 증적(`- 수동 지정 증적: {플로우|후킹 이벤트} {참조} {요약} ({비고}, {시각})`;
   저장소에서 사라진 대상은 ` → 현재 저장소에 없음 (증적 파일 참조)` 접미),
   증적(최대 120줄 코드 블록, 초과분은 `(외 N줄, JSON 리포트 참조)`; 후킹·트래픽 플러그인의 증적 줄 포함), 참고 URL.
10. `## 오류 항목 (자동 점검 실행 실패)`: 오류 항목의 비고·자동 요약·이력·증적.

JSON (`xraygun report --format json`)

```json
{
  "format": "xraygun-report", "format_version": 3, "generated_at": "...",
  "project": "...", "target": {...}, "backend": "...",
  "device": {"connected": true, "detail": "adb -s R3CT10ABCDE", "since": "..."},
  "environment": {"check": "adb.device_info", "status": "review", "summary": "...", "evidence": [...], "props": {...}, "pid": 12345, "user": 0, "users": [0, 10], "backend": "...", "ts": "..."},
  "artifact": {"path": "...", "name": "base.apk", "kind": "apk", "exists": true, "sha256": "...", "size": 12345678, "mtime": "...",
               "version": "1.4.2", "version_code": 142, "version_source": "manifest", "package": "...", "signer": {...},
               "min_sdk": 21, "target_sdk": 28, "debuggable": false, "splits": [...], "collected_at": "...", "notes": []},
  "engine": {"max_parallel": 4, "device_poll": 5, "watch_inputs": true, "watch_mode": "watchfiles", "hooks": {...}, "traffic": {...}},
  "hooks": {"enabled": true, "state": "attached", "state_ko": "부착됨", "session_id": "hk-20261113-104512-12345",
            "frida": {"host": "17.26.2", "server": "17.26.2", "runtime": "QJS", "version_match": true, "policy": "warn"},
            "scripts": [{"name": "crypto_params_android", "origin": "builtin", "mode": "observe", "state": "loaded", "events": 182, "items": ["CRYPTO-01", "CRYPTO-02"], ...}],
            "bypass_active": [], "restored_from": null, "skew_ms": 120, "counts": {...}, "signals": {...}, ...},
  "traffic": {"stats": {...}, "sessions": [{"id": "cap-20261113-101500", "ca_trust": "none", "tls_floor_lowered": false, "tweaks": [], "flows": 120, "tls_failures": 3, ...}],
              "hosts": [{"host": "api.example.com", "class": "first_party", "count": 80, "decrypted": 0, "tls_failed": 3, ...}],
              "pinning": ["api.example.com: ca_trust=none 양호 (세션 cap-20261113-101500) / ca_trust=user 양호 (세션 …) / ca_trust=system 양호 (세션 …) → 피닝 적용 (핸드셰이크 실패만 관측)"]},
  "checklist": {"name": "...", "version": "1.0", "groups": [...]},
  "standards_versions": {"masvs": "v2.1.0", "maswe": "v1.0.0", "mastg": "v2.0.0", "mobile_top10": "2024"},
  "summary": {"counts": {...}, "total": 98, "applicable": 85, "done": 44, "progress": 0.52, "fail_high": 15, "groups": [...], "running": 0, "queued": 0, "device": {...}},
  "standards": {"MASWE-0001": {"title": "...", "url": "..."}, ...},
  "items": [{"id": "STORAGE-01", "group": "STORAGE", "group_title": "...", "title": "...", "severity": "high", "severity_ko": "상",
             "method": "hybrid", "method_ko": "자동+수동", "platform": ["android", "ios"], "status": "fail", "status_ko": "취약",
             "locked": true, "note": "...", "note_manual": true, "auto_summary": "...", "evidence": ["..."],
             "results": {"source.grep": {"status": "fail", "summary": "...", "evidence": [...], "data": {...}, "ts": "..."},
                         "adb.screenshot": {"status": "review", "summary": "...", "evidence": [...], "data": {"files": ["screenshots/..png"]}, "ts": "..."}},
             "updated_at": "...", "updated_by": "홍길동",
             "pinned": [{"kind": "flow", "ref": "f-0217d9ea2b87", "label": "POST api.example.com/v1/login", "note": "...", "ts": "...", "by": "manual"}],
             "history": [{"ts": "...", "status": "fail", "by": "auto(startup)", "note": "...", "kind": "auto"},
                         {"ts": "...", "status": "fail", "by": "홍길동", "note": "...", "kind": "confirm"}],
             "checks": ["source.grep", "adb.prefs_plaintext"],
             "standards": {"masvs": {...}, "maswe": [...], "mastg": [...], "mtop10": [...]}, "tags": ["covers:COMMON-02"], "refs": [...]}]
}
```

`format_version` 3 은 `hooks`·`traffic`·항목별 `pinned` 가 추가된 형식이며(없는 키는 이전 판독기가 무시), `hooks`/`traffic` 는 서비스가 없으면 `null` 이다.
`hooks` 는 후킹 서비스 `status()` 그대로, `traffic` 은 `{stats, sessions, hosts, pinning}` 이다 (`pinning` 은 1차 도메인별 평가 문자열 목록 `{호스트}: ca_trust=none … /
ca_trust=user … / ca_trust=system … → 결론`; Markdown 은 같은 행을 `- 피닝 평가 (1차 도메인별, 항목별 평가 세션 기준):` 제목 아래 들여쓴 하위 항목으로 싣는다). 항목에는
`evaluated_at`(마지막 자동 실행 시각, 미수행 포함)이 실리고 `pinned` 원소는 대상이 저장소에 남아 있는지 `present` 를 담는다.
우회 스크립트 적용 구간(`bypass_intervals`)은 Markdown 리포트(`xraygun report -o …md`, `GET /api/report.md`)의 `## 후킹 관찰` 에 실린다.
`xraygun status --json` 과 대시보드의 "스냅샷(JSON)" 은 리포트가 아닌 엔진 스냅샷 원문(`/api/snapshot`, `hooks`·`traffic` 키는 서비스 `status()`)이며, 스냅샷의 항목에는 증적 파일
목록 `files[{check, path, url}]` 이 함께 실린다. 리포트에 쓰인 스크린샷 파일은 `evidence_dir/screenshots/` 에서 보관 수(`keep`)만큼만
남으므로 보고서에 첨부할 이미지는 생성 시점에 복사해 둔다.

## 13. 보안 주의사항

- API 와 대시보드에는 인증이 없다. 기본 바인드는 `127.0.0.1` 이며 `--host 0.0.0.0` 등으로 노출하면 같은 네트워크의 누구나 판정을
  바꾸고 증적·증적 파일을 열람할 수 있다 (서버는 시작 시 stderr 와 엔진 로그에 노출 경고를 남긴다). 격리된 진단망에서만 사용하고 원격
  접속이 필요하면 SSH 포트 포워딩을 쓴다 (2.4절의 Windows 절차 포함).
- 증적 파일 제공(`GET /evidence/<상대 경로>`): 대시보드에 접근할 수 있는 모든 클라이언트가 `target.evidence_dir` 아래의 모든 파일을
  내려받을 수 있다 — 마스킹 없이 저장되는 스크린샷(`screenshots/`), `xraygun pull` 의 `artifact.json`(APK 경로·해시·서명자·기기 표기),
  `ipa/` 에 추출된 IPA 내용(복호화된 실행파일·리소스 포함). 서버는 경로를 정규화해 `..`·절대 경로·드라이브 문자·심볼릭 링크로
  `evidence_dir` 밖을 가리키는 요청과 없는 파일을 404 로 거부하고 `Cache-Control: no-store` 와 보안 헤더를 붙이지만, 디렉터리 안의 파일을
  가려내지는 않는다. 따라서 `evidence_dir` 에는 도구가 만든 파일만 두고(상태 파일·설정 파일·소스를 같은 디렉터리로 지정하지 않음),
  `state_file` 과 같은 디렉터리(`.xraygun/`)를 `evidence_dir` 로 지정하지 않는다 (기본값은 하위 `evidence/` 로 분리).
- 브라우저 방어: 상태 변경 POST 와 `/ws` 는 `Origin` 헤더가 요청 `Host` 와 다르면 403 으로 거부하고(비브라우저 요청은 Origin 이 없어
  허용), 모든 요청의 `Host` 헤더가 IP 주소·`localhost`·서버 바인드 이름이 아니면 400 으로 거부하며(DNS 재바인딩 차단, 5.1절), 모든 응답(`/evidence/` 포함)에 `Content-Security-Policy`(동일 출처 스크립트·스타일, `img-src 'self' data:`, `connect-src 'self'
  ws: wss:`, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer` 를 붙인다. 대시보드는 증적 파일을 같은 출처의 `/evidence/` 경로로만 링크·이미지화하고 `..` 구간이 있는
  경로는 링크로 만들지 않는다. 이는 교차 출처 조작과 클릭재킹·스크립트 삽입을 막는 장치일 뿐 인증을 대신하지 않는다.
- 증적의 민감값은 `mask()` 로 일부만 남긴다 — 6자 이하는 전부, 8자 이하는 양끝 1자, 12자 이하는 2자, 그 이상은 최대 4자(길이의 1/4
  이하)만 노출한다. 그러나 logcat/syslog 줄, shared_prefs 키 이름, SQLite 컬럼명, DataStore 키, 파일 경로, URL, DevTools 페이지 URL·제목,
  프록시 주소 등 주변 문맥은 그대로 남으며, 스크린샷(`evidence_dir/screenshots/`)은 화면 내용을 마스킹 없이 저장한다. 상태 파일
  (`.xraygun/state.json`: 판정·증적과 플러그인 누적 상태 — 마스킹된 최근 탐지 줄, logcat 커서, 탐지 사용자 등), 증적 디렉터리, 리포트는
  진단 결과물로서 접근 통제·보관 기간 정책을 적용하고 공유 전에 검토한다.
- 점검 환경·아티팩트 기록은 기기 모델·OS 버전·빌드 유형·루팅 흔적·앱 버전·APK 해시·서명자 지문을 리포트와 스냅샷 JSON 에 남긴다.
  iOS 식별자(UDID·시리얼·MAC)는 마스킹하지만 Android 기기 사용자 목록·프로세스 pid 등은 그대로 기록된다.
- `sca.osv` 는 의존성 이름·버전을 `api.osv.dev` 에 전송한다. 외부 전송이 허용되지 않는 환경에서는 체크리스트 `params` 에 `offline: true`
  를 두거나 네트워크 실패 시 자동으로 남는 인벤토리를 수동 대조한다. `net.tls_scan` 은 `api_hosts` 에 직접(또는 `HTTPS_PROXY` 경유)
  접속한다. `adb.webview_debug` 는 루프백 포트로 `adb forward` 를 열어 DevTools `/json` 을 읽은 뒤 즉시 forward 를 제거한다.
- 기기 점검은 대상 앱의 데이터 디렉터리에 `run-as`/`su` 로 접근하고 `pm`, `dumpsys`, `screencap`, `idevicesyslog` 를 실행하며, Magisk
  기기에서는 `Shell` 앱에 슈퍼유저 권한을 부여한다. 점검 권한이 확인된 기기·앱에만 사용하고 점검 후 권한을 회수한다.
- 시뮬레이션(`--demo`, `device: demo`)은 내장 픽스처에 대한 결과이며 실제 기기 상태가 아니다. 리포트의 백엔드 표기
  (`demo(시뮬레이션)`)와 기기 상태 배지(`시뮬레이션`)로 구분한다.
- Windows 에서 `apktool.bat`·`jadx.bat` 은 `cmd.exe` 를 거쳐 실행되고 `shutil.which` 가 현재 디렉터리를 먼저 찾으므로, 점검 대상 산출물
  디렉터리 안에서 명령을 실행하지 않는다 (2.4절).
- 후킹·트래픽 증적(`evidence_dir/hooks/<세션>/*.jsonl`·`<스크립트>.log`·파일 증적·`crash_<ts>.txt`, `evidence_dir/flows/flows.jsonl`·`bodies/`·`sessions.json`·`device_state.json`·
  `ca_install_*.log`)은 두 단계 마스킹(스크립트·애드온의 1차, 서버의 2차)을 거친 값만 담지만 API 이름·호출 스택·호스트·경로·헤더 이름·쿠키 속성·본문 구조 같은 메타데이터는
  그대로 남는다. 모두 `GET /evidence/` 로 열람 가능하므로(이미지 인라인, 텍스트는 `text/plain`, 그 외는 내려받기 — HTML·JS·SVG 는 실행되지 않음) 상태 파일과 같은 보관·공유 정책을
  적용한다. 후킹 `file` 증적의 바이너리는 마스킹되지 않는다.
- 수집 토큰: `traffic.ingest_token` 은 설정 파일보다 환경 변수 `XRAYGUN_INGEST_TOKEN` 이 우선하고 애드온도 같은 변수에서 읽으므로 명령줄(`--set xraygun_token=`)에 값을 적지 않는다.
  `doctor --json` 은 토큰·`hooks.remote_token`·`hooks.params` 의 민감 이름 키를 `설정됨 (N자)` 로, `traffic.pii_markers`·`hooks.params` 의 `pii_markers` 를 `<marker:k>` 로 가린다. `POST /api/flows` 는 루프백 피어만 수락하며
  `traffic.allow_remote_ingest: true`(토큰 필수)로 LAN 피어를 허용하기보다 mitmdump 를 xraygun 과 같은 호스트에서 실행하고, 운영자가 관리하는 다른 호스트에서
  실행할 때만 그 호스트에서 `ssh -L 8765:127.0.0.1:8765` 터널을 연다.
- 전송 확장의 수집 토큰: Burp 전송 확장은 토큰을 Burp 환경 설정에 저장하지 않음 (설정 탭 입력값은 그 Burp 실행 동안만, 지속 지정은 Burp 실행 셸의 `XRAYGUN_INGEST_TOKEN` 또는
  `$HOME/.xraygun/burp-forwarder.properties` 의 `xraygun_token`, 파일 권한은 소유자 읽기 전용 권장). Caido 전달 플러그인은 Caido 변수 `XRAYGUN_INGEST_TOKEN`(비밀 변수 권장)에서
  읽고 로그·상태에는 설정 여부만 남긴다.
- xraygun 서버 포트(기본 8765)는 점검 대상 기기로 `adb reverse` 하지 않는다(기기에서 호스트로 들어오는 다른 터널도 같음). 터널을 거친 연결은 서버에 루프백 피어
  (`127.0.0.1`, `Origin` 없음)로 보여 루프백 검사가 무의미해지고, 점검 대상 앱을 포함한 기기의 모든 앱이 인증 없는 판정 변경·캡처 세션·후킹 제어·가져오기 API 를
  호출할 수 있다 (`ingest_token` 은 `POST /api/flows` 에만 적용). `adb reverse` 는 프록시 리스너 포트(`xraygun proxy set --usb`)에만 쓴다.
- 우회(technique) 스크립트는 앱 동작을 바꾸므로 점검 권한이 확인된 테스트 기기·앱에만 쓰고, 적용 구간은 관련 항목 판정 보류와 리포트 기록으로 남는다. 프로브 스크립트는
  런타임 보호가 있는 앱을 종료시킬 수 있다. 시스템 CA tmpfs 주입은 재부팅 시 소멸하며 `--dry-run` 토큰 확인 없이는 실행되지 않고, 도구는 `/system` 수정·`avbctl`·`remount`·
  Magisk 모듈 설치·`iptables` 를 수행하지 않는다 (3.1절).
- `ca check --ssh` 는 점검자 소유 탈옥 기기에 공개 키로만 접속해 신뢰 저장소 파일을 읽기만 한다 (원격 쓰기·설정 변경 명령 없음, 비밀번호
  미사용·미저장, 호스트 키 자동 수락 없음). 받은 사본은 임시 디렉터리에서 해석 직후 삭제되며 증적 디렉터리에 남지 않는다. 판정 근거(행·사용 제약)는
  `--json` 출력으로 보관한다.
- 후킹 서비스는 기기에서 root 권한의 frida-server 와 통신하고 앱 프로세스에 코드를 주입하며, 트래픽 수집은 프록시 CA 로 TLS 를 복호화한다. 두 경로 모두 점검 권한이 확인된
  자기 소유 테스트 기기·앱에만 사용하고 점검 뒤 `xraygun proxy clear`·`xraygun ca uninstall`·frida-server 종료로 환경을 되돌린다.

한계와 위험 (후킹·트래픽; 설계 시 확인하지 못해 점검자 기기에서 검증이 필요한 사항 포함)

- 앱이 계측 아래에서 종료될 수 있다(RASP·anti-Frida·핫 훅·UI 스레드 오용). 관측 스크립트는 반환값을 바꾸지 않고 빈도를 제한하며 프로브는 마지막에 적용하지만, 부착 직후
  종료는 증적(`startup_terminated`, 크래시 보고)으로 남기고 자동 재기동하지 않는다. 크래시 보고 내용은 frida-server 가 제공하는 범위에 의존한다.
- 호스트 `frida` 와 기기 `frida-server` 의 마이너 버전 차이 허용 범위는 보증되지 않는다 (`version_policy: warn` 기본, 동일 버전 권고).
- spawn 모드로 앱을 기동하는 중에 도구를 종료하거나 연결이 끊겼을 때의 앱 재개는 Linux 용 frida-server 와 대역 프로세스로만 확인했다. 실기기 미검증 사항: USB 를 뽑았다 꽂은 뒤의 재개,
  Android·iOS 의 기동 요청이 도중에 끊겼을 때 앱의 상태, 재개를 거절하는 오류의 형식 (재개가 보장되지 않는 경우는 docs/HOOKS.md).
- 지연 브리지의 `recv().wait()` 는 엔진 루프가 멈추면 에이전트 스레드를 막는다 (루프는 항상 비동기, `prepend` 레시피로 대체 가능). 실기기 프로세스에서의 브리지 동작은 점검자
  기기에서 확인한다.
- 같은 Java 메서드를 여러 스크립트가 후킹할 때 먼저 적용한 스크립트의 해제가 나중 훅을 끊을 가능성이 있어 관측 스크립트의 해제·재적용을 제한한다 (실기기 수용 절차 4단계로 확인).
- 트래픽 귀속은 세션·리스너·호스트 분류·UA·SNI·(선택) 전면 앱 샘플링의 점수 사다리에 소켓 소유자 UID(Android, 루트 셸 필요 빌드 다수)·WireGuard 앱별 터널·후킹 접속
  조인 근거를 더한 구조. `usb` 전송(`adb reverse`)은 클라이언트가 루프백이라 UID 귀속 미적용, 후킹 접속 조인은 호스트·시각 일치(±2초)라 `strong` 상한.
  `min_attribution` 미만 플로우는 판정에서 제외되고 `귀속 불확실 {n}건 제외` 로 표시. 후킹 관측을 증적 jsonl 이어 읽기로 받는 구성(후킹 서비스 버퍼
  미연결)은 반복 관측이 `evidence_count` 줄 기록 시점(100건마다·10초마다)의 마지막 시각만 보여 반복 요청 일부만 조인. 아래 기기 동작은 설계·데모·가짜 adb
  로만 확인한 실기기 미검증 사항 (점검자 기기에서 확인 필요):
  - 소켓 소유자 UID: Android 버전·빌드별 셸 권한의 `/proc/net/tcp`·`tcp6` 읽기 가능 여부, `adb root`·`su -c` 동작(Magisk 승인 대화상자 지연 포함),
    셸 권한의 `/proc/sys/kernel/random/boot_id` 읽기(읽지 못하는 빌드는 재연결 때만 UID 표 초기화, 엔진 기기 감시 주기(5초) 안의 기기 교체는 판별 불가),
    `pm list packages -U` 출력 형식과 Android 8 미만 `dumpsys package` 대체 경로, 다중 사용자·업무 프로필 uid, 소켓 표 조회 비용(1초 간격, 대기 플로우가
    있을 때만)·표에 없는 앱 UID 의 패키지 표 즉시 재조회·300초 갱신 비용과 실기기 adb 지연, Android 13 이상 SDK 샌드박스 프로세스의 uid, Wi-Fi NAT·에뮬레이터(10.0.2.2)·테더링 환경의 클라이언트
    소스 포트·주소 보존(보존되지 않으면 UID 귀속 미적용, 근거 없음).
  - WireGuard 앱별 터널: mitmproxy WireGuard 모드에서 실제 앱(Android WireGuard 앱 Included Applications)의 클라이언트 주소(예: 10.0.0.1)와
    sockname = 원 목적지 동작, 터널 소켓의 `/proc/net/tcp*` 행, iOS WireGuard 앱의 앱별 터널 미지원(iOS 대상은 `traffic.wireguard_apps` 무시로 처리).
  - 후킹 접속 조인: 후킹 `url`·`connect` 시각과 프록시 플로우 시작 시각 차이(±2초 창), `skew_ms` 측정 정확도, `network_apis_android`·`network_apis_ios`
    스크립트의 실제 인자 모양(호스트·포트·IP 표기), 실제 이벤트 빈도에서 후킹 서비스 메모리 버퍼 폴링(0.5초) 비용.
  - 전면 앱 샘플링: 기기별 `dumpsys activity` 형식 차이.
- Burp 프로젝트 로깅 텍스트 가져오기는 실측 샘플 없이 작성된 실험 기능이다 (Burp 저장 항목 XML 이 1차 경로). `.mitm` 가져오기는 서버 프로세스의 mitmproxy(Python 3.12 이상)가 필요하다.
- Burp 전송 확장(`contrib/burp-xraygun-forwarder`)은 Proxy 도구의 HTTP 응답만 전송 (Repeater·Intruder 등 시험자가 만든 요청 제외). TLS 실패(`tls_failed_client`)·TLS 버전·
  암호군·SNI·인증서·기기 포트·WebSocket 메시지·비HTTP TCP 는 Montoya 가 노출하지 않아 미전송 → 피닝 사다리(NETWORK-04/05/06 의 `flow.pinning`)와 `flow.tls` 는 mitmproxy
  애드온 경로로 판정, 포트 기반 소켓 소유자 귀속 불가. Content-Encoding zstd 미해제 (JDK 해제기 없음, 원문 base64). 이식하지 않은 Python 코덱(일본어·중국어
  다중 바이트 등)의 비ASCII 본문은 본문 전체 자리표시자. 끝에 다른 바이트가 붙은 손상된 br 본문은 JDK 용 Brotli 해제기가 해제 성공으로 처리 (애드온은 해제
  실패로 원문 유지). 시각은 Burp 처리 시점 근사값. 실제 Burp Suite 에
  불러온 동작과 실기기 트래픽은 미검증 (실제 Burp 미검증·실기기 미검증: 개발 환경에서는 Montoya 인터페이스 가짜 객체, 애드온과 같은 출력을 확인한 골든 사례 21건,
  실제 xraygun 수집 서버 전송으로만 확인).
- Caido 전달 플러그인(`contrib/caido-xraygun-forwarder`)은 node 와 QuickJS 엔진(WASM 빌드)에서만 실행 확인했고 Caido 런타임에서는 실기기 미검증이다
  (패키지 설치·적재, `onInterceptResponse` 호출 범위, `Body.toRaw()` 의 압축·chunked 상태, `caido:http` fetch 의 Content-Length 처리, `crypto` 모듈,
  환경 변수 읽기; 목록은 플러그인 README 9절). TLS 핸드셰이크 실패·WebSocket·비HTTP TCP 이벤트는 Caido SDK 에 없어 전달되지 않으므로 피닝 사다리의
  핸드셰이크 실패 증적은 mitmproxy 애드온 경로에서만 수집되고, TLS 버전·암호군·클라이언트 주소도 전달되지 않는다.
  플러그인 종료·언로드 이벤트가 SDK 에 없어 비활성화·재적재·Caido 종료 시 전송 대기열과 연결 실패 보존 이벤트가 전송 없이 사라지고 `미전송 N건`
  요약도 없음 → 수집 서버 중단 중에 플러그인을 끄거나 Caido 를 종료했다면 Caido HTTP 기록을 내보내(JSON 또는 CSV)
  `xraygun flows import <파일> --kind caido_json`(또는 `caido_csv`)으로 보충. 이식하지 않은 Python 코덱의 비ASCII 본문은 본문 전체 자리표시자.
- 두 전송 확장의 IPv6 리스너: 서버가 `client.sockname`(`["::1", 8080]` 등)을 `traffic.proxy_listen` 과 같은 `[::1]:8080` 표기로 정규화하고
  (`flows/attribution.py` `format_listener`), 리스너 비교는 (호스트, 포트) 정규화 키라 이전 저장 표기 `::1:8080` 도 같은 리스너로 판정한다 (P14).
  실제 Burp 의 IPv6 `listenerInterface` 값 형식과 Caido 의 IPv6 리스너 운용은 실기기 미검증.
- Android 14 이상 시스템 CA 주입은 OEM 빌드(SELinux, `su` 구현, 빈 APEX 디렉터리)에서 실패할 수 있다. 기기 프록시가 남은 채 연결이 끊기면 `proxy restore` 로 복구한다.
  `adb reverse` 가 `adb root` 뒤에도 유지되는지는 미검증.
- 기기·호스트 시각 차이는 후킹 부착 시 `hello.deviceNow` 로 측정해 `hook.*` 판정 창과 증적 줄 시각만 호스트 시각으로 보정하고(저장 이벤트·후킹 패널은 기기 시각),
  `adb shell date +%s` 측정값(`xraygun proxy status`)은 참고용이다. 긴 세션 중 드리프트는 재부착 시에만 다시 측정한다. toybox `date +%s` 지원은 미검증.
- 복원된 후킹 관측은 앱 재설치·데이터 초기화 뒤에는 오래된 판정을 유지할 수 있다 (`hooks.restore_hours`, `hooks restart` 로 초기화).
- `traffic.auto_session` 의 자동 세션은 `ca_trust: unknown` 으로 기록되어 `flow.pinning` 이 `확인필요` 에 머문다 (`flows session update --ca-trust` 로 기록).
- iOS 신뢰 저장소 확인(`ca check --ssh`)의 실기기 미검증 사항: 설정 > 일반 > 정보 > 인증서 신뢰 설정 스위치가 `tsettings` 에 기록하는 값(전체 신뢰
  = 빈 배열 행은 Apple 평가 규칙과 공개 도구 사례에 근거, 스위치를 끈 상태가 행 삭제인지 제한 사전인지는 미확인), iOS 17 이상 uuid 열 값과
  신뢰 도메인의 대응, 탈옥 환경(rootful·rootless)에서 root SSH 셸의 데이터 볼트(`/private/var/protected/trustd/private`) 읽기 허용 여부, 기기 원격
  셸의 PATH 와 `scp`·`sftp-server` 위치, iOS 13 계열 이하의 기기 파일 경로. 이 경우 화면 확인 후 `xraygun flows session update --ca-trust system|none`.
- Windows: frida 휠(3.13 win_amd64)·Apple Mobile Device Support 경유 usbmuxd 동작은 미검증이며 lint 의 `frida.attach(0)` 가 불가하면 정규식 검사만 수행한다.
- 내장 브리지 번들(frida-tools 14.13.1, LGPL-2.0-or-later WITH WxWindows-exception-3.1)의 재배포 조건은 배포 전에 법무 검토가 필요하다 (15절).

범위 밖 기능 (구현하지 않는 기능과 사유)

- HTTP 요청 재전송·변조·퍼징: 도구는 앱이 실제로 보낸 트래픽을 관찰·판정하며 서버로 요청을 만들어 보내지 않는다 (재전송·변조는 점검 대상 서버의 상태를 바꾸고
  별도의 점검 범위 합의가 필요). `flow.session` 의 로그아웃 뒤 토큰 재사용(AUTH-08)은 관측된 플로우만으로 추정해 `확인필요` 로 두므로, 확정은 프록시 도구의 재전송 기능
  (Burp Repeater, Caido Replay, `mitmdump -C <저장 파일>`)으로 수행하고 결과를 비고·수동 지정 증적으로 남긴다. Burp 전송 확장도 Repeater·Intruder 요청은 보내지 않는다.
- Frida Gadget 재패키징(비루팅·비탈옥 기기 계측): 점검 기기는 frida-server 를 실행하는 루팅·탈옥 기기를 전제로 하므로 APK/IPA 에 Gadget 을 넣고 다시 서명하는 기능은
  제공하지 않는다 (재서명 빌드는 서명·무결성 검증 결과가 원본과 달라 원본 앱의 점검 근거가 되지 않음). frida-server 가 응답하지 않는 기기는
  `비탈옥/비루팅 상태(access=jailed) 또는 frida-server 미응답 → … (Gadget 재패키징은 범위 밖)` 으로 진단한다.
- 내장 추적 도메인 목록: 공개 추적 목록(DuckDuckGo Tracker Radar·TDS, Exodus Privacy 등)의 재배포 조건(라이선스)을 확인하지 못해 패키지에 넣지 않는다. `flow.hosts` 의
  추적 도메인 판정(PRIVACY-10 등)은 점검자가 받은 파일을 `traffic.tracker_list`(DuckDuckGo TDS·Exodus JSON·도메인 목록 형식)로 지정할 때만 동작하고, 없으면
  `… → 미분류 호스트 소유 확인, 추적 목록 미제공 시 tracker_list 지정`(확인필요)으로 남는다.

## 14. 테스트와 개발

```bash
. .venv/bin/activate
pytest -q -p no:cacheprovider        # 기기·네트워크 없이 DemoAdb/DemoIos·FakeAdb/StubIos·DemoFrida/FakeFridaDriver·DemoTraffic·가짜 idevice* 스크립트·임시 디렉터리로 실행 (3,607개 테스트, 전체 실행 약 5분)
python3.10 -m venv .venv310 && .venv310/bin/pip install -e '.[dev]' && .venv310/bin/python -m pytest -q -p no:cacheprovider   # 지원 하한 버전 회귀 확인 (3.11 도 같은 방식, frida·mitmproxy 가 없는 환경은 해당 시험 skip)
XRAYGUN_MITM_PYTHON=/path/to/mitm-venv/bin/python pytest -q -p no:cacheprovider tests/test_proxy_addon.py tests/test_flows_parsers.py  # 별도 venv 의 mitmproxy 로 애드온 자체 시험·mitmdump 재생·.mitm 가져오기까지 실행 (변수 없으면 해당 케이스 skip)
pytest -q -p no:cacheprovider tests/test_contrib_burp.py              # Burp 전송 확장: 수집 계약·애드온 동일성·상수 동기화, gradle·java 가 있으면 빌드·JUnit·실제 수집 서버 전송 (없으면 해당 시험 skip)
(cd contrib/burp-xraygun-forwarder && gradle test jar)                 # Burp 전송 확장 단독 빌드·JUnit (JDK 21, Gradle 8, Maven Central 의존성)
pytest -q -p no:cacheprovider tests/test_contrib_caido.py             # Caido 전달 플러그인: node 로 핵심 모듈·진입점·빌드 묶음 실행 (node 20.6 이상, 없으면 skip)
pytest -q -p no:cacheprovider tests/test_contrib_pycodecs.py          # 두 전송 확장 공용 charset 자료: 최신 여부·두 사본 동일성·참조 해석기와 Python 코덱 일치
python contrib/tools/gen_pycodecs.py --check                            # charset 자료 최신 여부 (Python 3.13 기준, 갱신은 --check 없이 실행 → 두 사본 함께 생성)
XRAYGUN_SKIP_REAL_FRIDA=1 pytest -q -p no:cacheprovider tests/test_hooks_real_frida.py tests/test_builtin_scripts_ios.py  # 로컬 프로세스 주입(frida.attach) 케이스 생략
python -m xraygun.proxy_addon --selftest                                # mitmproxy 설치 환경에서 애드온 자체 시험 (taddons 기반)
node contrib/caido-xraygun-forwarder/build.mjs --out /tmp/caido-pkg      # Caido 전달 플러그인 패키지 빌드 (node 20.6 이상, 의존성 없음)
python scripts/merge_checklist.py                                       # parts/*.yaml → mobile_masvs_ko.yaml
python scripts/validate_checklist.py xraygun/checklists/mobile_masvs_ko.yaml
python scripts/export_checklist.py --check                              # docs/CHECKLIST.md 최신 여부 (CI)
ruff check xraygun scripts tests                                        # 정적 검사 (ruff 가 설치되어 있을 때)
node scripts/screenshots/dashboard_shot.js docs/screenshots http://127.0.0.1:8861/   # 화면 캡처 재생성 (사전: xraygun serve --demo android --port 8861); TUI 는 scripts/screenshots/tui_shot.py → svg2png.js
xraygun serve --demo --no-run-on-start               # Android 시뮬레이션 (Ctrl-C 로 종료)
xraygun serve --demo ios --port 8766                 # iOS 시뮬레이션 (두 플랫폼 모두 플러그인 오류 0건)
```

- 시뮬레이션 백엔드는 실기기에서 확인된 출력 형식을 재현한다: Android 사용자 0·10 의 설치 목록과 `pm list users`, `<db>-wal` 프레임에만 있는
  레코드, DataStore protobuf, Android 12 이상 클립보드 길이 치환 출력(`DemoAdb(clipboard_redacted=True)`), `/proc/net/unix` 의 DevTools 소켓과
  `adb forward` 스텁 HTTP 서버, `dumpsys connectivity/wifi` 의 네트워크별 프록시, idevicesyslog 1.3.0 형식 상태 줄과 `<private>` 마스킹 줄.
  엔진 테스트는 시간 초과·슬롯 대기·플랫폼 필터·초기화 재실행·기기 해제/재연결·입력 변경·plugin_state 복원·점검 환경·아티팩트를 다룬다
  (`tests/test_core_engine.py`). 서버 테스트는 8765 외의 포트를 쓴다.
- 후킹·트래픽 테스트: `tests/test_hooks_{scripts,protocol,service,real_frida,demo}.py`(머리말·lint·메시지 규약·마스킹·상태 기계·재부착·복원·가짜 드라이버 `FakeFridaDriver` 의 가상
  시계, 로컬 `sleep`/`perl` 프로세스 주입), `tests/test_hook_checks.py`(`hook.observe`/`hook.probe` 규칙과 §7.2 파라미터 세트), `tests/test_builtin_scripts_{android,ios}.py`
  (59개 내장 스크립트의 머리말·태그 어휘·Frida 17 API·QuickJS 컴파일·스텁 브리지 시나리오), `tests/test_flows_{parsers,store,service}.py`·`tests/test_flow_checks.py`(가져오기
  형식·마스킹·저장소·세션·귀속·`flow.*` 규칙), `tests/test_deviceproxy.py`·`tests/test_proxy_addon.py`(CA 해시 openssl 대조, 주입 스크립트 `sh -n`, 애드온 옵션·마스킹·재전송),
  `tests/test_deviceproxy_ios.py`(Apple 스키마 3종의 합성 `TrustStore.sqlite3`, PATH 앞의 ssh·scp 대역(POSIX 전용, Windows 는 대역 시험 생략)),
  `tests/test_contrib_caido.py`(Caido 전달 플러그인: node 로 핵심 모듈·진입점·빌드 묶음 실행, 애드온과의 마스킹·이벤트 동등성, charset 해석의 Python 코덱
  동일성(euc_kr·cp949 의 모든 2바이트 쌍)·미이식 코덱 본문 마스킹·괄호 호스트 URL 검사·토큰 형식 검사, 로컬 수신기로 배치·재시도·
  보존, `caido:http` 대체 모듈의 `init(sdk)` 경로, 실제 xraygun 서버 수집; node 없으면 skip), `tests/test_contrib_burp.py`(Burp 전송 확장: 골든 사례 수집 계약·애드온
  동일성·`client`·`server` 키 집합의 애드온 `_conn` 일치·Java 상수 동기화·표현 규칙, gradle·java 가 있으면 빌드·JUnit·실제 xraygun 수집 서버 전송·jar 연결 시험·
  HttpClient 전송 형태·`ParityHarness` 로 Java charset·UTF-8·URL 해석의 Python 직접 비교; 없거나 Maven Central 의존성을
  해석할 수 없으면 해당 시험 skip), `tests/test_contrib_pycodecs.py`(공용 charset 자료: 생성기 `--check`, Caido·Burp 사본 동일성·ASCII 전용, 참조 해석기와
  Python 코덱·애드온 `_decode_text` 일치, 표현 규칙),
  `tests/test_p12_{api,cli,ui}.py`(REST·CLI·헤드리스 Chromium 대시보드), `tests/test_p13_attribution_ui.py`(대시보드 플로우 상세의 귀속 근거별 줄: 라벨 동기화,
  node 로 함수 원문 실행), `tests/test_packaging.py`(내장 스크립트·브리지 번들·템플릿·데모 데이터의 패키지
  포함과 선택 의존성 구성, contrib 소스의 패키지 제외). 포트: 8911–8913 헤드리스 대시보드, 8914–8916 CLI/서버, 8917–8919 mitmdump/애드온, 8923 Caido 전달
  플러그인 수신기·서버(사용 중이면 임의 포트), 8927–8929 Burp 전송 확장 시험(실제 xraygun 수집 서버·전송 형태 수신기, 빈 포트 선택).
  시뮬레이션 픽스처: `xraygun/demo/hooks/<platform>/<스크립트>.jsonl`(한 줄 `{"t": 초, "message": {...}, "data": null}` 또는 `{"t", "detach", "crash"}`), `xraygun/demo/traffic/*.har`·`*_events.jsonl`,
  `tests/fixtures/hooks/*.js`, `tests/fixtures/flows/*`(HAR 변형, Burp XML·로그, Caido, `.mitm`, 애드온 이벤트), `tests/fixtures/certs/*`.
- 실기기 검증은 자동 테스트 범위 밖이다. 새 기기·도구 버전에서 다른 출력 형식을 보면 그 원문을 시뮬레이션 백엔드와 테스트 픽스처에 추가해
  회귀 테스트로 고정한다 (11절).
- 환경 주의: Chromium 은 `TMPDIR` 아래에 유닉스 소켓(경로 상한 108바이트)을 만들므로 긴 `TMPDIR` 에서는 DevTools 포트가 열리지 않는다(`…/json 응답 없음:
  Connection refused`). 헤드리스 Chromium 시험(`tests/test_p12_ui.py`, `tests/test_web_static.py`)은 `TMPDIR` 이 60자를 넘으면 Chromium 자식 프로세스에만
  `/tmp` 를 넘기고(`chrome_env()`, `/tmp` 에 쓸 수 없으면 사유와 함께 skip), CLI 는 경로·URL·명령이 든 줄과 stderr 진단(오류·경고)을 콘솔 폭에서 나누지 않아
  경로를 단언하는 CLI 시험도 `TMPDIR` 길이와 무관하다. 126자 `TMPDIR` 에서 전체 시험 통과(frida 로컬 주입 시험 포함). `frida.attach(0)` 가 남기는
  `idund --background` 도우미 프로세스는 몇 분 뒤 스스로 종료한다. pytest-randomly 는 개발 의존성에 없으므로 실행 순서 무작위화는 적용되지 않는다.
  지원 하한 Python 3.10.20·3.11.18 전체 실행도 실패 0건(추가 skip 7개는 코덱 별칭 자료를 3.13 기준으로만 비교하는 버전 조건): 전달 플러그인 대응
  시험의 괄호 호스트 기준값은 실행 Python 과 무관하게 3.13 `urlsplit` 규칙(대문자 `V` IPvFuture 호스트 `http://[V1.x]/` 허용)으로 계산
  (`tests/test_contrib_pycodecs.py` 의 `forwarder_urlsplit_rule()`), 이벤트 루프 지연 상한(50 ms) 시험은 측정 직전 `gc.collect()`·`gc.freeze()` 로
  전체 순환 GC 를 측정 구간 밖으로 이동. 측정값과 시험 이름은 docs/SPEC.md 10절.

주요 모듈: `xraygun/models.py`(Status, CheckItem, CheckSpec(timeout), ItemState(history kind, pinned), CheckResult, Target), `checklist.py`(YAML 로더),
`config.py`(xraygun.yaml, EngineConfig, HooksConfig, TrafficConfig, 데모 프로젝트, 시작 경고), `engine.py`(실행·스케줄러·기기 감시·입력 감시·환경/아티팩트·영속화·
`EngineBridge`·자동 연결·`trigger_checks`·`pin_evidence`), `server.py`(FastAPI, `/evidence/`, `/api/hooks*`, `/api/flows*`), `client.py`(WsClient, InProcessClient),
`report.py`(형식 버전 3), `standards.py`, `checks/`(플러그인; `hook.py`, `flow.py`), `hooks/`(`service.py` 상태 기계, `driver.py` frida.aio, `scripts.py` 머리말·lint·템플릿,
`bridges.py` + `bridges/` 내장 번들, `protocol.py` 메시지·마스킹·버퍼·증적, `demo.py`, `doctor.py`, `builtin/*.js`, `templates/*.js`), `flows/`(`model.py`, `masking.py`, `parsers.py`,
`store.py`, `hosts.py`, `attribution.py`, `service.py`, `demo.py`), `proxy_addon.py`(mitmproxy 애드온, xraygun 을 import 하지 않음), `deviceproxy.py`(Android 프록시·CA 도우미,
소켓 소유자 표, iOS 안내), `deviceproxy_ios.py`(iOS 신뢰 저장소 SSH 점검), `tui.py`, `web/`(index.html, app.js, style.css), `demo/`(Android/iOS 픽스처, `hooks/`, `traffic/`).
패키지 밖: `contrib/caido-xraygun-forwarder/`(Caido 백엔드 플러그인: `src/core.js` 순수 JavaScript 핵심, `src/pycodecs.js` 생성 charset 자료, `src/index.js` 진입점,
`build.mjs`; xraygun 을 import 하지 않음), `contrib/burp-xraygun-forwarder/`(Burp Suite Montoya 확장: `com.xraygun.burp` 처리기·설정 탭, Montoya 비의존
`com.xraygun.burp.core` 봉투·마스킹·charset(`PyCodecs`, 생성 자료 `pycodecs.json`)·전송; Gradle), `contrib/tools/gen_pycodecs.py`(두 확장 공용 charset 자료
생성기, 표준 라이브러리만 사용).

## 15. 라이선스와 출처 고지

- OWASP MASVS, MASWE, MASTG 는 OWASP Mobile Application Security(MAS) 프로젝트의 저작물로 Creative Commons Attribution-ShareAlike 4.0
  International(CC BY-SA 4.0) 라이선스를 따른다. 본 도구의 체크리스트는 해당 표준의 식별자(MASVS 컨트롤, MASWE ID, MASTG-TEST ID)와
  제목을 참조하며, `xraygun/standards/*.json` 과 `docs/standards/*.md` 는 OWASP/maswe, OWASP/mastg 저장소의 메타데이터에서 생성한
  파생물이다. 출처: https://mas.owasp.org
- OWASP Mobile Top 10 2024 는 OWASP Foundation 의 저작물이다. 출처: https://owasp.org/www-project-mobile-top-10/
- 체크리스트의 한국어 설명·점검 절차와 본 도구의 코드는 위 표준의 파생물 여부와 무관하게 별도의 저작물이며, 코드 라이선스는
  `pyproject.toml` 에 아직 명시되어 있지 않으므로 배포 전에 지정한다.
- `xraygun/hooks/bridges/{java,objc,swift}.js` 는 frida-tools 14.13.1 에 포함된 frida-java-bridge 7.0.13·frida-objc-bridge 8.0.6·frida-swift-bridge 번들의 사본이며
  라이선스 문구(LGPL-2.0-or-later WITH WxWindows-exception-3.1)는 `xraygun/hooks/bridges/COPYING`, 출처·sha256 은 `MANIFEST.json` 에 있다. 재배포 조건은 배포 전에
  검토한다. `frida` 패키지 자체는 wxWindows Library Licence 3.1, mitmproxy(애드온이 사용하는 API)는 MIT 라이선스다.
- `contrib/burp-xraygun-forwarder` 의 jar 는 Brotli 해제기 `org.brotli:dec` 0.1.2(MIT License, Copyright (c) 2009, 2010, 2013-2016 by the Brotli Authors)를 포함하며
  라이선스 문구는 jar 안 `META-INF/LICENSE-brotli.txt`. Montoya API(`net.portswigger.burp.extensions:montoya-api` 2025.12)는 Burp 가 제공하는 컴파일 전용 의존성 (jar 미포함).
  `contrib/caido-xraygun-forwarder` 는 외부 패키지를 포함하지 않는다(빌드 묶음은 자체 소스만). 두 확장의 코드는 본 도구 코드와 같은 조건이다.
- 본 도구는 보안 점검 권한이 확인된 애플리케이션과 기기에만 사용한다.
