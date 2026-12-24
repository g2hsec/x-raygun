# x-raygun 후킹 스크립트 작성 안내

프로젝트 디렉터리의 `hooks/` 에 Frida 스크립트(`*.js`)를 저장하면 x-raygun 이 부착 시점에 자동으로 적용하고, 머리말의 `items` 에 적힌
체크리스트 항목에 `hook.observe` 점검 행을 자동으로 연결해 스크립트가 보낸 관측·판정 메시지로 항목을 판정한다. 본 문서는 그 스크립트를
작성·검증·운용하는 절차와 규약(머리말 문법, `xr.*` 프리루드 API, 메시지 규약 `xraygun.hook/1`, 마스킹, Frida 17 호환 규칙, 브리지,
템플릿, 자동 연결, 세션 복원, 내장 스크립트 카탈로그, 문제 해결, 실기기 수용 점검)을 다룬다. 설치·설정·CLI 전반은 README 2절·4절·5.13절,
엔진·서비스 사양은 docs/SPEC.md 13절 참조.

목차

1. [개요와 동작 원칙](#1-개요와-동작-원칙)
2. [빠른 시작](#2-빠른-시작)
3. [스크립트 위치·탐색·참조](#3-스크립트-위치탐색참조)
4. [머리말 문법](#4-머리말-문법)
5. [모드와 적용 순서](#5-모드와-적용-순서)
6. [xr.* 프리루드 API](#6-xr-프리루드-api)
7. [메시지 규약 xraygun.hook/1](#7-메시지-규약-xraygunhook1)
8. [마스킹 규칙](#8-마스킹-규칙)
9. [Frida 17 호환 규칙 (16 → 17 이전표)](#9-frida-17-호환-규칙-16--17-이전표)
10. [브리지 (Java / ObjC / Swift)](#10-브리지-java--objc--swift)
11. [템플릿 (xraygun hooks new)](#11-템플릿-xraygun-hooks-new)
12. [작성 예제 1: Android Java 메서드 관측 (STORAGE-01)](#12-작성-예제-1-android-java-메서드-관측-storage-01)
13. [작성 예제 2: iOS Objective-C 메서드 관측 (STORAGE-03)](#13-작성-예제-2-ios-objective-c-메서드-관측-storage-03)
14. [검증 (xraygun hooks lint)](#14-검증-xraygun-hooks-lint)
15. [자동 연결과 판정 규칙](#15-자동-연결과-판정-규칙)
16. [세션 복원·재시작·병합](#16-세션-복원재시작병합)
17. [내장 스크립트 카탈로그와 태그](#17-내장-스크립트-카탈로그와-태그)
18. [운용 주의 사항](#18-운용-주의-사항)
19. [문제 해결](#19-문제-해결)
20. [실기기 수용 점검 절차](#20-실기기-수용-점검-절차)

## 1. 개요와 동작 원칙

| 구분 | 내용 |
|---|---|
| 전제 | `xraygun.yaml` 의 `hooks.enabled: true`, 루팅 Android 10 이상 또는 탈옥 iOS 15 이상 점검 기기, 호스트 `frida` 패키지(`pip install 'xraygun[hooks]'`, 17.x)와 동일 버전의 `frida-server`(root) 실행 (`xraygun doctor -p xraygun.yaml` 의 `frida` · `브리지 번들` · `frida-server (기기)` 행으로 확인) |
| 자동 적용 | `hooks/` 아래 `*.js` 가운데 머리말 `autorun: true`(observe/custom 기본값) 스크립트는 부착(attach) 또는 기동(spawn) 시점에 자동으로 적용된다. 설정 키 없이 파일을 두는 것만으로 다음 부착부터 동작 |
| 자동 연결 | 머리말 `// @xraygun items: STORAGE-01` 의 항목에 엔진 시작 시 연결(`hooks.autobind`, 기본 true): 항목에 `hook.observe` 스펙이 있으면 그 스펙의 `scripts` 에 추가(기존 태그 규칙·`absent_status`·주기 유지), 없으면 새 `hook.observe` 스펙(`absent_status: review`, 30초 주기) 추가 (15절). 대시보드·TUI·리포트에 일반 점검 행으로 표시되고 행 판정은 스크립트 `verdict`/`finding` 상태와 태그 분류 결과를 합친 최악값이다 (더 나은 `verdict` 는 증적 줄로만 남음, 15절·설계 결정 B66) |
| 관측 전용 | 내장 스크립트는 MASTG 동적 테스트가 요구하는 API 호출과 인자(마스킹)를 기록할 뿐 반환값·동작을 바꾸지 않는다. 앱의 보호 기능을 무력화하는 우회(technique) 스크립트는 내장 제공하지 않으며(설계 결정 D1), 점검자가 `mode: technique` 로 저장한 스크립트만 수동 적용 대상이다 (5절) |
| 마스킹 | 스크립트 안의 `xr.str`/`xr.maskLike` 1차 마스킹과 호스트의 2차 마스킹(`protocol.mask_text`)을 모두 거친 값만 증적·상태 파일·WS·UI 에 남는다 (8절). 마스킹을 끄는 설정은 없다 |
| 증적 | `evidence_dir/hooks/<세션 id>/` 에 스크립트별 `<이름>.jsonl`·`<이름>.log`·파일 증적·`session.json`·크래시 보고가 남고 대시보드 `/evidence/` 경로로 열람한다 (16절) |
| 호환 | 머리말 없는 파일(Frida CodeShare·objection 조각)도 `mode=custom, bridges=auto` 로 받아들이며, 규약을 모르는 `send()` 페이로드는 `raw` 태그의 증적으로 남는다. Frida 16 전용 API 는 lint 가 이전 방법을 안내한다 (9절) |

## 2. 빠른 시작

```bash
xraygun init                                  # xraygun.yaml + hooks/README.md + hooks/example_observe.js.disabled 생성
# xraygun.yaml: hooks.enabled: true, target.package/device 기재 (traffic.pii_markers 를 두면 입력 마커 마스킹·태그에 쓰임)
xraygun hooks new prefs_sensitive_keys --template java-method --platform android --items STORAGE-01
#   → hooks/prefs_sensitive_keys.js 생성: __CLASS__/__METHOD__/__TAG__ 자리를 실제 값으로 수정
xraygun hooks lint                            # 머리말·QuickJS 구문(frida.attach(0).compile_script)·Frida 17 호환 검사
xraygun hooks list                            # 내장 + 프로젝트 스크립트 표 (출처·모드·플랫폼·항목·autorun·검증)
xraygun hooks run --duration 60               # 서버 없이 부착 → 60초 관찰 → 스크립트별 요약 표 (증적: evidence_dir/hooks/<세션>/)
xraygun serve -p xraygun.yaml                 # 엔진 시작: 자동 부착(hooks.autostart) → autorun 스크립트 적용 → STORAGE-01 에 hook.observe 행
```

```
스크립트 생성: hooks/prefs_sensitive_keys.js → 머리말 items 와 훅 대상 수정 후 xraygun hooks lint
prefs_sensitive_keys: 정상
검사 1개: 오류 0개
```

서버 실행 중의 동작은 `xraygun hooks status`(세션 상태·스크립트 표), `xraygun hooks events --follow`(이벤트 스트림), 대시보드 `후킹`
패널(상태 줄·스크립트 칩·이벤트 표·`부착/분리/재시작/스크립트 적용…/프로브 실행` 버튼), TUI 의 `h` 키(하단 패널 로그 → 후킹 → 트래픽)로
확인한다. 항목 상세의 `후킹 관찰` 절에는 그 항목에 연결된 스크립트의 최근 이벤트가 표시되고, 리포트에는 `## 후킹 관찰` 절과 항목별 증적이 실린다.

## 3. 스크립트 위치·탐색·참조

- 탐색 범위: `hooks.scripts_dir`(기본 `hooks`, 프로젝트 파일 기준 상대 경로) 바로 아래의 `*.js` 와 한 단계 아래 디렉터리(`hooks/custom/*.js`)의
  파일. 이름이 `_` 또는 `.` 으로 시작하는 파일과 확장자 `.disabled` 파일은 목록에 `비활성` 으로 표시되고 적용되지 않는다. 2 MiB 를 넘는 파일은
  거부(`스크립트 크기 초과(2 MiB) → 번들 분할`), UTF-8 BOM 은 제거한다.
- 이름 충돌: 프로젝트 스크립트의 `name` 이 내장 스크립트와 같으면 프로젝트 파일이 내장을 대체한다 (`내장 스크립트 대체: {name} → {path}`).
  `hooks.disabled` 에 적힌 이름은 내장·프로젝트를 가리지 않고 적용하지 않는다.
- 참조 형식 (체크리스트 `scripts:` 인자, `xraygun hooks load NAME`, `xraygun hooks run --script REF`): `builtin:<이름>`(내장 강제), `<이름>`(프로젝트 우선 → 내장; 플랫폼
  접미사 생략 가능: Android 대상에서 `crypto_params` 는 `crypto_params_android`), `custom/<파일>.js` 또는 구분자가 있는 경로(프로젝트 디렉터리
  기준). 없는 참조는 `후킹 스크립트 없음: {ref} → xraygun hooks list 로 확인`.
- 내장 선택 (`hooks.builtin`): `auto`(기본, 체크리스트의 `hook.*` 스펙이 참조하는 내장 스크립트만) · `all` · `none` · `[이름 목록]`. `xraygun hooks load`·
  `hooks probe` 같은 점검자 동작은 `auto` 필터와 무관하게 내장 전체에서 찾는다.
- 변경 감지: 엔진의 입력 감시가 `scripts_dir` 아래 변경을 보면 다시 스캔·검증하고 이미 적용된 스크립트는 `stale` 로 표시한다
  (`스크립트 변경 감지: {name} → xraygun hooks load {name} 또는 xraygun hooks restart 로 적용`). 세션 도중 자동으로 다시 적용하지는 않는다
  (관측 버퍼가 초기화되므로). `xraygun hooks load NAME` 은 적용 중인 스크립트의 재적용(`스크립트 재적용: {name} (관측 버퍼 유지)`)이다.
- 스캔 캐시: `(경로, 크기, mtime)` 으로 캐시하므로 플러그인 실행마다 디렉터리를 다시 걷지 않는다. lint 결과는 `evidence_dir/hooks/lint-cache.json` 에 sha256 기준으로 캐시된다.

## 4. 머리말 문법

파일 첫 40줄 안의 `// @xraygun 키: 값` 줄(한 줄에 지시문 하나, 정규식 `^\s*//\s*@xraygun\s+(?P<key>[a-z_]+)\s*:\s*(?P<value>.*?)\s*$`)이 머리말이다.
첫 줄의 `#!` 는 건너뛴다. 알 수 없는 키는 경고, 같은 키가 반복되면 마지막 값이 적용된다(경고).

| 키 | 값 | 기본값 | 의미 |
|---|---|---|---|
| `name` | `[a-z][a-z0-9_]{1,63}` | 파일 이름 정규화 값 | 버퍼·증적 경로·UI 의 식별자. 내장과 같으면 대체 규칙 적용 |
| `platforms` | `android`, `ios` 쉼표 목록 | 파일 접미사(`_android`/`_ios`) 또는 둘 다 | `target.platform` 이 포함될 때만 적용 |
| `mode` | `observe` \| `probe` \| `technique` \| `custom` | 내장 `observe`, 프로젝트 `custom` | 5절. `observe` 는 `finding`/`verdict` 송신 불가(lint 오류, 런타임에서는 로그로 강등) |
| `items` | `^(STORAGE\|CRYPTO\|AUTH\|NETWORK\|PLATFORM\|CODE\|RESILIENCE\|PRIVACY)-\d{2}$` 쉼표 목록 | 비어 있음 | 자동 연결 대상이자 `verdict`/`finding` 의 기본 라우팅 대상. 체크리스트에 없는 ID 는 lint 경고·런타임 로그 1회 |
| `tests` | `MASTG-TEST-\d{4}` 쉼표 목록 | 비어 있음 | 참고용 (UI·리포트 표기) |
| `autorun` | `true` \| `false` | observe/custom `true`, probe/technique `false` | 부착·기동 시 자동 적용 여부 |
| `run_last` | `true` \| `false` | probe `true` | 관측 스크립트와 프로브 게이트 이후에 적용 |
| `priority` | 정수 0–99 | 50 | 적용 순서 (낮은 값 먼저) |
| `bridges` | `java`, `objc`, `swift` 쉼표 목록 \| `auto` \| `none` | `auto` (android → java, ios → objc, swift) | 제공·선행 삽입할 브리지 (10절). iOS 대상에 `java` 는 lint 오류 (`bridges=java 는 Android 전용`) |
| `params` | 한 줄 JSON 객체 또는 `k=v;k2=v2` | `{}` | 문서화된 기본값. 병합 순서 머리말 `params` < `hooks.params[이름]` < 스펙 `args` |
| `frida` | `>=17` 또는 `>=17.26` | `>=17` | 호스트 frida 최소 버전. 미충족 시 `Frida 버전 요구 미충족 ({req}) → 스크립트 건너뜀` |
| `description` | 한 줄 (200자 이내, 표현 규칙 준수) | 비어 있음 | `hooks list`·대시보드·리포트 |
| `version`, `author` | 자유 문자열 | `1`, 비어 있음 | 증적 머리 정보 |
| `timeout` | 정수 5–300 | `hooks.script_timeout` | 스크립트별 로드 예산(초). probe/technique 에는 자동 해제 타이머 |

- 머리말이 없는 파일: `mode=custom, autorun=true, items=[], bridges=auto` 로 받아들이고 lint 가 `머리말 없음 → 기본값 적용 (mode=custom, bridges=auto)`
  경고를 낸다. 이름은 파일 이름을 정규화한 값(소문자, `[a-z0-9_]` 외 문자는 `_`, 연속 `_` 축약, 앞뒤 `_` 제거, 숫자 시작이면 `s_` 접두, 64자 절단)이며
  정규화가 일어나면 `스크립트 이름 정규화: {stem} → {name}` 경고가 붙는다. `name` 지시문을 적으면 정규식을 그대로 요구한다.
- ESM 번들 (`frida-compile` 출력, 첫 줄이 U+1F4E6 마커): 머리말을 담을 수 없으므로 같은 키를 JSON 객체로 적은 사이드카 `<파일>.js.json` 을 둔다.
  사이드카가 없으면 `mode: custom, autorun: false, platforms: 둘 다` 로 취급한다. 번들은 프리루드 없이 그대로 전달되며(앞에 코드를 붙이면 구문 오류)
  파라미터는 `xraygun:init` 메시지로 받는다 (10절).

예 (`xraygun init` 이 `hooks/example_observe.js.disabled` 로 생성하는 골격):

```js
// @xraygun name: example_observe
// @xraygun platforms: android
// @xraygun mode: custom
// @xraygun items: STORAGE-01
// @xraygun tests: MASTG-TEST-0287
// @xraygun autorun: false
// @xraygun bridges: java
// @xraygun params: {"keys": ["token", "password"]}
// @xraygun description: SharedPreferences putString 키 관측 예제
Java.perform(function () {
  const Editor = xr.javaUse("android.app.SharedPreferencesImpl$EditorImpl");
  if (!Editor) { xr.log("warn", "EditorImpl 미발견"); return; }
  xr.hookAll(Editor, "putString", function (args, ret) {
    xr.evidence("SharedPreferences.Editor.putString", [args[0], args[1]], { tags: ["prefs-write"], backtrace: xr.bt() });
  });
});
```

## 5. 모드와 적용 순서

| 모드 | 용도 | autorun 기본 | 송신 가능 메시지 | 적용 시점 |
|---|---|---|---|---|
| `observe` | 내장 관측 스크립트. API 호출·인자(마스킹)·태그만 기록 | true | `evidence`, `log`, `file`, `progress` (`finding`/`verdict` 는 lint 오류) | 부착·기동 시 `priority` → 이름 순 |
| `custom` | 점검자 스크립트 (프로젝트 기본값). 관측과 함께 항목 판정 메시지 송신 가능 | true | 전부 (`verdict` 는 머리말 `items` 의 항목에만) | 관측 스크립트와 같은 순서 |
| `probe` | 후킹 탐지 프로브 (RESILIENCE-10). 민감 API 를 후킹해 길이·해시만 기록, API 별 `finding{fail}` 1회 | false | 전부 | `hook.probe` 의 `auto_load`, `xraygun hooks probe`, 대시보드 `프로브 실행` 으로만. 관측 스크립트가 전부 적용되고 부착 후 `delay_seconds` 가 지난 뒤(프로브 게이트) |
| `technique` | 점검자가 저장한 우회 스크립트 (내장 제공 없음) | false | `log` 중심 | `xraygun hooks load NAME`, REST `POST /api/hooks/scripts/{name}/load`, 대시보드 `스크립트 적용…` 으로만. 항상 마지막에 적용 |

- 적용 순서: (1) 내장 observe 와 프로젝트 observe/custom 스크립트를 `priority`(0–99, 기본 50) → 이름 순으로 순차 적용, (2) probe, (3) technique,
  (4) 머리말 `run_last: true` 스크립트는 관측 스크립트 적용 완료·프로브 게이트(`probe_gate()`) 뒤에 별도 로더가 순차 적용한다(게이트는 run_last 스크립트를 세지 않음).
  순차 적용은 어떤 스크립트의 실패가 다른 스크립트의 오류를 가리지 않게 하기 위한 것이며, `hooks.load_budget`(기본 120초)이 지나면 상태는
  `부착됨` 이 되고 남은 스크립트는 백그라운드에서 계속 적용된다 (`적용 지연 스크립트 {n}개 → 백그라운드 계속`).
- spawn 모드(`hooks.mode: spawn` 또는 `hooks attach --mode spawn`): 앱을 재기동해 일시 정지한 상태에서 autorun 스크립트를 `stage=early` 로 적용한 뒤
  재개한다 (`resume_grace`, 기본 10초 안에 적용이 끝나지 않아도 재개). `Application.onCreate` 구간(StrictMode, `setWebContentsDebuggingEnabled`)과
  앱 델리게이트 초기화(iOS 딥링크 처리기·백그라운드 스냅샷·신뢰 평가 처리기 검사)는 이 모드에서만 관측된다. attach 모드로 부착하면 해당 내장 스크립트가
  `attach 모드 → … spawn 모드 권고` 경고를 남긴다. spawn 모드에서 앱이 종료되면 자동으로 재기동하지 않고 같은 패키지의 attach 대기(`앱 대기`)로 전환한다.
- 기동한 앱의 재개 보장: 재개 전에 도구를 종료하거나(Ctrl-C, SIGTERM) 세션이 끊기거나 오류가 나면 앱을 바로 재개한다
  (`기동 후 … → 일시 정지 프로세스 재개 (pid {pid})`). 기기가 재개를 거절할 때만 앱을 종료한다. 연결이 끊겨 재개를 확인하지 못한 앱은 연결이 돌아오면 재개한다: 5초마다
  확인하며(재접속하지 않는 `hooks detach` 뒤·오류·`hooks.reconnect: false` 포함), 재접속할 때는 부착하기 전에 재개한다. 재개되기 전에는 `부착됨` 으로 표시하지 않는다.
  그사이 다른 기기를 연결해도 기억하고 있다가 앱을 기동한 기기가 돌아오면 재개한다(USB 대신 무선 adb 로 다시 연결해 기기 id 가 바뀐 경우 포함).
  이렇게 재개한 앱의 초기화 구간은 관측되지 않았으므로 필요하면 `xraygun hooks restart --mode spawn` 으로 다시 기동한다.
- 재개가 보장되지 않는 경우: 도구를 강제로 끝냄(`kill -9`, 정리 중 Ctrl-C 재입력, 터미널 창 닫기), 연결이 끊긴 채 도구를 종료하고 몇 초 안에 돌아오지 않음, 종료 요청 뒤 5초 안에
  앱 기동이 끝나지 않음, 기기 id 가 바뀌어 돌아왔을 때 다른 USB 기기도 연결되어 있음(한 대만 남기면 재개). 앱이 멈춰 있으면 기기에서 강제 종료 후 재실행.
- 공유 훅 대상 규칙: 여러 스크립트가 같은 Java 메서드를 후킹할 수 있으므로(예: `Cipher.getInstance` 를 storage_writes·crypto_params·프로브가 함께 후킹)
  관측(observe) 스크립트의 해제·재적용은 가장 마지막에 적용된 것만 허용한다. 그 외에는 `409 관측 스크립트 해제·재적용은 세션 재시작으로 수행 → xraygun hooks restart`.
  probe/technique/custom 스크립트는 항상 해제·재적용 가능하다 (마지막에 적용되므로). `xraygun hooks unload NAME` 으로 내린 스크립트는 명시적 `hooks load`·`hooks restart`
  전까지 재부착·자동 적용(`ensure_loaded` 결과 `unloaded`)에서 제외되고 해당 행에는 `[{name}] 수동 해제됨 (xraygun hooks load {name})` 줄이 남는다.
- technique 스크립트 정책 (D1): 적용되면 이름이 `status.bypass_active` 에 들어가고, (a) `hook.observe` 스펙의 `suspend_on` 목록(정확한 이름 또는 fnmatch 글롭,
  예: `bypass_root_*`)과 일치하거나 (b) 그 스크립트의 머리말 `items` 가 항목을 지목하면 해당 행은 `확인필요`(`우회 스크립트 {names} 적용 중 → 판정 보류, 해제 후 재평가`)
  로 보류된다. `flow.pinning` 은 이름이 `bypass_pinning_*`, `*unpinning*`, `*pinning*`, `*ssl*` 과 일치하거나 머리말 `items` 가 NETWORK-04/05/06 을 지목하는
  technique 스크립트가 적용된 동안 보류되고, 그 구간에 수집된 복호화 플로우는 피닝 부재 근거에서 제외된다. 적용 구간은 리포트 `## 후킹 관찰` 의
  `우회 스크립트 적용 구간` 줄과 캡처 세션의 `우회 스크립트` 열에 남는다. 머리말 `timeout` 이 지나면 자동 해제된다. 재부착 시 probe/technique 는 자동으로
  다시 적용하지 않는다 (`프로브·우회 스크립트는 재부착 시 자동 적용하지 않음 → 필요 시 수동 적용`).
- 프로브 안내: `xraygun hooks probe` 는 `프로브 스크립트는 런타임 보호가 있는 앱을 종료시킬 수 있음 → 관측 완료 후 실행 (계속: y)` 확인을 거친다 (`--yes` 로 생략).
  프로브 적용 직후 세션이 종료되면 RESILIENCE-10 은 `양호`(방어 대응 관측), 콜백 데이터가 오면 `취약`, 둘 다 아니면 `확인필요` 가 된다.

## 6. xr.* 프리루드 API

호스트가 고전 스크립트 앞에 `const __XRAYGUN__ = {...};` 상수와 `_prelude.js` 를 붙여 전역 `xr` 을 제공한다. 스크립트는 `send()` 대신 `xr.*` 송신 함수만
쓰고, `recv().wait()` 는 브리지 로더 전용이다(JS 스레드 차단). 프리루드는 `Java`/`ObjC`/`Swift` 전역을 직접 읽지 않으며(지연 브리지 접근자가 로드를
유발), 상태 확인은 `xr.bridgeState` 로만 한다.

| 멤버 | 시그니처 / 값 | 설명 |
|---|---|---|
| `xr.params` | 객체 | 병합된 파라미터 (머리말 `params` < `hooks.params[이름]` < 스펙 `args`; `xraygun:init` 메시지로 갱신 가능) |
| `xr.script`, `xr.session` | 문자열 | 스크립트 이름, 후킹 세션 id (`hk-…`) |
| `xr.stage` | `"early"` \| `"late"` | spawn 적용(`early`) 또는 attach 적용(`late`) |
| `xr.platform`, `xr.package` | 문자열 | `android` \| `ios`, 대상 패키지·번들 ID |
| `xr.apiLevel`, `xr.osVersion` | 정수 / 문자열 | 기기 API 레벨, OS 버전 |
| `xr.maxEvents`, `xr.seq` | 정수 | 스크립트별 링 버퍼 상한, 마지막 송신 seq |
| `xr.send(kind, body, data)` | `kind` 문자열, `body` 객체, `data` ArrayBuffer(선택) | 공통 필드(`schema, kind, script, seq, ts, tid, dropped`)를 채워 `send()`. 보통 아래 전용 함수를 쓴다 |
| `xr.evidence(api, args, extra)` | `api` ≤ 160자, `args` 배열(각 원소 `xr.str` 적용), `extra` = `{ret, tags, test, items, backtrace, extra, module}` | 관측 1건. `items` 를 주면 그 항목 행에만 집계 (7절 라우팅) |
| `xr.finding(status, summary, extra)` | `status` ∈ `pass\|review\|fail`, `summary` ≤ 300자, `extra` = `{items, test, api, args, tags, backtrace, extra}` | 판정 메시지 (probe/custom/technique 만). 요약은 `<관찰 사실> → <영향/판단>` |
| `xr.verdict(item, status, summary, extra)` | `item` 항목 ID, `extra` = `{test, evidence: [문자열 ≤ 40개], extra}` | 항목 판정 메시지 (custom 만, 머리말 `items` 의 항목만). 같은 (스크립트, 항목)의 최신 값이 유지 |
| `xr.log(level, msg)` | `level` ∈ `debug\|info\|warn\|warning\|error`, `msg` ≤ 1000자 | 스크립트 로그 (`<이름>.log`; info 이상은 엔진 로그 `hook` 분류, 초당 20건 제한) |
| `xr.file(name, mime, buf, extra)` | `name` `^[A-Za-z0-9._-]{1,80}$`, `mime` ≤ 80자, `buf` ArrayBuffer, `extra` = `{items, test, note}` | 파일 증적 (`hooks/<세션>/<스크립트>/<seq:06d>_<name>`, `hooks.max_file_bytes` 이하). 텍스트는 `xr.send("file", {name, mime, size, extra: {text}})` 로도 가능 |
| `xr.progress(phase, extra)` | `phase` ∈ `init\|hooked\|idle\|error\|unsupported`, `extra` = `{hooked, failed, detail, done, total}` | 설정 진행 상황. `unsupported` 의 `detail` 은 항목 증적에 `[{script}] {detail}` 로 표시 |
| `xr.str(v)` | 임의 값 → 문자열 | null → `"null"`, ArrayBuffer → `<bytes:N>`, 객체는 `toString`/`JSON.stringify`, 256자 절단 후 `xr.maskLike` |
| `xr.maskLike(s)` | 문자열 → 문자열 | Bearer 토큰·JWT·16자리 카드번호·주민등록번호·휴대전화·이메일 형태를 `<masked:N>` 으로 (길이 보존) |
| `xr.trunc(s, n)` | 문자열, 길이(기본 256) | 절단 (끝에 `…`) |
| `xr.hash(bytesOrString)` | → sha256 16진 문자열 또는 null | `Checksum.compute("sha256", …)` (값 대신 해시만 기록할 때) |
| `xr.objcStr(p)` | NativePointer → 문자열 | ObjC 브리지가 로드된 상태에서만 `new ObjC.Object(p).toString()` 을 `xr.str` 로 (원시값 포인터에 쓰지 않는다) |
| `xr.bridgeState(name)` | `"Java"\|"ObjC"\|"Swift"` → `absent\|served\|loaded` | 접근자 호출 없이 전역 상태만 확인 |
| `xr.bt(ctx, n)` | `ctx` Interceptor 의 `this.context`(선택), `n` 프레임 수(기본 12) | Java 브리지가 로드되어 있으면 Java 스택, 아니면 `Thread.backtrace` (브리지를 새로 로드하지 않음). 프레임은 200자 절단 |
| `xr.ratelimit(key, perSec)` | 키, 초당 허용 수(기본 20) → bool | 토큰 버킷. false 면 송신 생략하고 생략 건수는 다음 이벤트의 `dropped` 에 보고 |
| `xr.once(key)` | 키 → bool | 첫 호출만 true (판정 메시지 1회 송신 등) |
| `xr.javaUse(name)` | 클래스 이름 → 래퍼 또는 null | `Java.use` 의 예외를 null 로 |
| `xr.hookAll(cls, method, fn)` | 래퍼, 메서드 이름, `fn(args, retval, this)` → 후킹한 오버로드 수 | 모든 오버로드에 대해 원본 실행 뒤 `fn` 호출. 반환값은 바꾸지 않는다. 콜백 예외는 경고 로그로 흡수 |
| `xr.objcHook(cls, sel, fn)` | 클래스 이름, 셀렉터(`"- writeToFile:atomically:"`), `fn(args, retval, this)` → listener 또는 null | `ObjC.available` 과 클래스·셀렉터 존재를 확인한 뒤 `Interceptor.attach(impl)`. `args` 는 네이티브 포인터 배열(`args[0]` self, `args[1]` _cmd, `args[2]` 부터 인자, 6개까지) |
| `xr.cHook(mod, sym, fn)` | 모듈 이름 또는 null, 내보내기 이름, `fn(args, retval, this)` → listener 또는 null | `Process.findModuleByName(mod).findExportByName(sym)`, 실패 시 `Module.findGlobalExportByName(sym)` (Frida 17 API) |
| `xr.hello()` | — | 시작 메시지 (프리루드가 자동 호출) |

`__XRAYGUN__` 상수(고전 스크립트) 또는 `xraygun:init` 메시지(ESM 번들, `recv("xraygun:init", …)`)로 전달되는 값: `{params, script, session, stage, platform,
package, apiLevel, osVersion, frida, maxEvents}`.

## 7. 메시지 규약 xraygun.hook/1

모든 메시지는 `schema`(`xraygun.hook/1`), `kind`, `script`, `seq`, `ts`(기기 `Date.now()`, ms), `tid` 를 가진다. 호스트 `parse_message` 가 종류별 필수·선택
필드와 상한을 검사하고(`counts.invalid`, 스크립트당 처음 3건 로그 `잘못된 메시지 ({사유}) → 스키마 xraygun.hook/1 확인 [{script}]`), `schema` 가 없는 페이로드는
`evidence{api: "send", args: [json ≤ 1 KiB], tags: ["raw"]}` 로 보존한다(`counts.legacy`). `console.*` 출력은 `log` 이벤트, 잡히지 않은 JS 오류
(`type: error`)는 level `error` 의 `log` 이벤트가 되며 줄 번호는 프리루드 길이만큼 보정된다.

| kind | 필수 | 선택 | 수집기 동작 |
|---|---|---|---|
| `hello` | `fridaVersion, runtime, pid, arch, platform, deviceNow` | `bridges` | 상태의 `frida.server/runtime` 채움, 버전 정책 검사, 세션 첫 hello 에서 시각 차이 `skew_ms` 측정(2초 초과 시 경고), 로그 `스크립트 적용: {script} (Frida {ver}, {runtime})` |
| `evidence` | `api`(≤ 160), `args`(≤ 32개 × ≤ 512자) | `ret`(≤ 512), `tags`(≤ 16개, `^[a-z0-9:_-]{1,40}$`), `test`, `items`, `backtrace`(≤ 24 × 200자), `extra`(깊이 ≤ 3, ≤ 4 KiB), `module` | 마스킹 후 버퍼 추가. `(api, sha1(args))` 가 같으면 `count`·`last_ts` 증가(새 태그 합집합, 라이브 관측의 `items` 힌트로 갱신해 복원된 옛 힌트 대체). 판정 재실행을 유발하지 않음 (주기 평가) |
| `finding` | `status`(`pass\|review\|fail`), `summary`(≤ 300, `→` 없으면 ` → 스크립트 판정` 보강) | `items, test, api, args, tags, backtrace, extra` | probe/custom/technique 만 수락. observe 가 보내면 `log(warn)` 1회로 강등. 대상 항목의 `hook.observe` 행 재평가(2초 디바운스) |
| `verdict` | `item`, `status`, `summary` | `test`, `evidence`(≤ 40줄), `extra` | custom 만, 머리말 `items` 의 항목만 (그 외 `verdict 대상 항목이 머리말 items 에 없음: {item}` 로그). (스크립트, 항목)별 최신 값 유지, 행 재평가 |
| `log` | `level`, `msg`(≤ 1000) | — | `<이름>.log`; info/warn/error 는 엔진 로그 `hook` 분류 (스크립트당 초당 20건, 초과분 `… 외 {n}건 생략`) |
| `file` | `name`, `mime`, 바이너리 `data` 또는 `extra.text` | `items, test, note(≤ 300), size` | `hooks/<세션>/<스크립트>/<seq:06d>_<name>` 저장 (`hooks.max_file_bytes` 초과 시 `파일 증적 용량 상한 초과 → 저장 생략: {name}`). 텍스트 MIME 은 저장 전 마스킹, `.html/.htm/.js/.mjs/.svg/.xml/.xhtml/.shtml` 이름은 `.txt` 를 덧붙여 저장 |
| `progress` | `phase` | `hooked, failed, detail(≤ 200), done, total` | `scripts[].progress`; `error`/`unsupported` 는 항목 증적 줄로 표시 |

예 (스크립트가 보내는 페이로드):

```json
{"schema": "xraygun.hook/1", "kind": "evidence", "script": "prefs_sensitive_keys", "seq": 12, "ts": 1763040000123, "tid": 2301,
 "api": "android.app.SharedPreferencesImpl$EditorImpl.putString", "args": ["auth_token", "<masked:28>"],
 "tags": ["prefs-write", "sensitive"], "test": "MASTG-TEST-0287",
 "backtrace": ["com.example.app.LoginActivity.onLoginSuccess(LoginActivity.java:88)"]}
```

```json
{"schema": "xraygun.hook/1", "kind": "verdict", "script": "prefs_sensitive_keys", "seq": 13, "ts": 1763040000130, "tid": 2301,
 "item": "STORAGE-01", "status": "review",
 "summary": "민감 키 auth_token SharedPreferences 저장 호출 관측 → 저장 값 암호화 여부 수동 확인",
 "test": "MASTG-TEST-0287", "evidence": ["putString(auth_token)"]}
```

```json
{"schema": "xraygun.hook/1", "kind": "finding", "script": "hook_detection_probe_android", "seq": 3, "ts": 1763040001000, "tid": 2302,
 "status": "fail", "summary": "javax.crypto.Cipher.doFinal 후킹 콜백 수신 (입력 48바이트, sha256 3f1c…) → 런타임 무결성 검증 부재",
 "api": "javax.crypto.Cipher.doFinal", "tags": ["probe-callback"]}
```

```json
{"schema": "xraygun.hook/1", "kind": "progress", "script": "webview_settings_android", "seq": 1, "ts": 1763040000050, "tid": 2301,
 "phase": "hooked", "hooked": 9, "failed": 0}
```

- `items` 힌트 라우팅: `evidence` 의 `items` 가 비어 있으면 그 스크립트에 연결된 모든 항목 행의 후보가 되고, `items: ["CRYPTO-02"]` 처럼 지목하면 그 행에만
  집계된다. 내장 스크립트는 이 힌트로 정보성 이벤트를 판정 행에서 분리한다
  (예: `network_apis_android` 의 https URL·TLS 설정 이벤트는 NETWORK-03 에만, Authorization 헤더 설정(`auth-header`)은 AUTH-02 의 증적 전용 행에만,
  `network_apis_ios` 는 Authorization 계열 헤더를 실은 요청(`auth-header`)을 NETWORK-03 과 AUTH-02 에, `trust_eval_android` 의 앱 정의
  X509TrustManager.checkServerTrusted 와 `trust_eval_ios` 의 앱 인증 챌린지 처리기·그 문맥의 SecTrust 평가·앵커 지정(`trust-eval`·`custom-anchor`)은
  NETWORK-04 와 NETWORK-06 증적 행에(iOS 의 자격증명 생성·처분 값·정책·예외·SecureTransport 옵션은 NETWORK-04 에만), `crypto_params_android` 의 IV
  이벤트는 CRYPTO-02, 해시는 CRYPTO-04, 난수는 CRYPTO-08, raw-key/keystore-param 은 STORAGE-04/CRYPTO-12; `crypto_params_ios` 의 `key-multiuse` 는
  CRYPTO-03 (Android·iOS 공통 행); `keychain_access_ios` 는 키 사용 조건 태그(`keychain-bound`·`user-presence`·`secure-enclave`)가 있는 이벤트만
  STORAGE-05·STORAGE-01·CRYPTO-12 에, 일반 조회·삭제·기록은 STORAGE-05·STORAGE-01 에만. `biometric_ios` 의 `keychain-bound` 는 CRYPTO-12 를 지목하지만
  CRYPTO-12 스펙은 `keychain_access_ios` 만 지정해 그 행에 집계되지 않음: `keychain_access_ios` 가 같은 SecAccessControlCreateWithFlags 호출을
  `keychain-bound`(사용자 존재 계열 플래그면 `user-presence` 추가)로, 인증 컨텍스트·조작 프롬프트·인증 UI 정책을 붙인 Keychain 조회·기록을
  `user-presence`(인자 `authContext=`)로 이미 기록하므로 중복 관측 배제). 지목된 항목 ID 가 체크리스트에 연결되어 있지 않으면
  `미연결 항목 {item} ({script}) → autobind 비활성 또는 체크리스트 스펙 없음, 로그로만 기록` 로그가 1회 남는다. 반대로 `items` 를 비워 보내는 이벤트는 플러그인이
  스펙 `scripts` 로 좁힌 버퍼에서만 집계하므로, 여러 머리말 항목이 공유하는 관측(`logging_android`·`logging_ios` 의 `verbose` → STORAGE-07·RESILIENCE-13)은
  그 항목 스펙마다 스크립트를 지정해야 행에 닿는다 (빠지면 `scripts/validate_checklist.py` 가 `scripts 에 없음` 경고).
- 잠금 항목(수동 판정 고정)에 대한 `finding`/`verdict` 는 버퍼에만 쌓이고 판정을 바꾸지 않는다 (`잠금 항목 {item} → 후킹 관측은 버퍼에만 축적, 판정 미변경`).
- 세션 종료(분리·재시작)는 연결된 모든 항목을 `by="hook-end"` 로 한 번 더 평가해 부재 기반 판정이 실제 세션 길이로 확정되게 한다.

## 8. 마스킹 규칙

- 1차 (스크립트, `xr.str` → `xr.maskLike`): Bearer 토큰(스킴 유지), JWT(`eyJ…`), 16자리 카드번호, 주민등록번호, 휴대전화 번호, 이메일 형태를 `<masked:N>`
  (N = 원래 길이)으로 바꾼다. 인자는 256자에서 절단된다. 내장 스크립트는 여기에 더해 민감 키 이름 아래의 값 전체, 식별자(해시 접두만), URL 쿼리 값 등을
  스크립트 안에서 먼저 가린다.
- 2차 (호스트, `protocol.mask_text`, 설정 불가): `args`·`ret`·`summary`·`msg`·`extra`·`note`·`evidence` 의 모든 문자열에 프로젝트 민감 패턴
  (`checks.adb.SENSITIVE_PATTERNS`: 비밀번호·토큰·카드·주민번호 등)과 이메일·UUID/IDFA·ANDROID_ID(16자리 16진)·16자리 숫자 패턴을 적용해 `<masked:N>` 으로 치환한다
  (스킴 접두 유지, 길이 보존). `traffic.pii_markers` 값은 패턴 마스킹에 앞서 `<marker:k>` 로 치환되며 값 자체는 어디에도 저장되지 않는다. JWT(JWS 헤더.클레임[.서명],
  JWE)는 헤더·클레임이 JSON 으로 해석될 때 토큰 전체를 한 구간으로 가린다(서명 조각이 남지 않음; `{"jwt": "eyJ…"}`, `Bearer eyJ…`, `token=eyJ…` 처럼 긴 문자열 안의
  토큰도 대상). 제어 문자(C0·DEL·C1, 줄바꿈·탭·CR 제외)와 양방향 서식 문자는 저장 전에 `\\xNN`/`\\uNNNN` 표기로 바뀐다(`backtrace` 도 같음). `backtrace` 는
  200자 절단(코드 위치만). 원문 값은 `ItemState.results`·jsonl·WS·UI 어디에도 도달하지 않는다. 플러그인이 만드는 요약·증적 줄은 생성 지점에서 한 줄로 정리된다
  (줄바꿈 `\\n`·`\\r` 표기).
- 입력 마커 태그: `sdk_data_android`/`sdk_data_ios` 처럼 머리말 `params` 에 `pii_markers` 키를 선언한 스크립트에는 서비스가 `traffic.pii_markers` 값을
  `params.pii_markers` 로 넘겨 준다(`hooks.params.<이름>.pii_markers` 나 스펙 `args` 로 덮어쓰기 가능). 값이 전달되어야 스크립트가 `marker` 태그를 붙일 수 있고,
  호스트 마스킹은 값을 가릴 뿐 태그를 추가하지 않는다. 플로우 쪽에서도 애드온이 원본에서 가린 값(자격증명 키 아래 값)은 서버의 마커 비교 대상이 될 수 없다.
- 파일 증적: 텍스트 MIME(`text/*`, `application/json|xml|javascript|x-www-form-urlencoded|*+json|*+xml`)은 저장 전에 같은 2차 마스킹을 거친다. 바이너리는
  그대로 저장되므로 화면·메모리 덤프 류는 점검 권한이 확인된 기기에서만 남기고 보관 정책을 적용한다. `GET /evidence/` 는 이 파일들을 텍스트 또는 내려받기로만
  제공한다 (HTML/JS 로 실행되지 않음).
- 프로브 스크립트는 인자·반환 데이터의 길이와 sha256 접두만 보낸다.

## 9. Frida 17 호환 규칙 (16 → 17 이전표)

Frida 17 은 `Java`/`ObjC`/`Swift` 전역을 내장하지 않고(10절 브리지), 정적 `Module.*`·`Memory.read*/write*` API 를 제거했다. 다음 표의 왼쪽 형태가 보이면
lint 가 경고와 함께 오른쪽 형태를 안내한다.

| Frida 16 (제거됨) | Frida 17 | lint 메시지 |
|---|---|---|
| `Module.findExportByName(mod, name)` / `Module.getExportByName(mod, name)` | `Process.getModuleByName(mod).getExportByName(name)`; 모듈 미지정(`null`)은 `Module.findGlobalExportByName(name)` / `Module.getGlobalExportByName(name)` | `Frida 16 전용 API 사용 (Module.findExportByName) → Process.getModuleByName(...).findExportByName 또는 Module.findGlobalExportByName 로 변경 권고` |
| `Module.findBaseAddress(name)` / `Module.getBaseAddress(name)` | `Process.findModuleByName(name).base` / `Process.getModuleByName(name).base` | 동일 형식 |
| `Module.ensureInitialized(name)` | `Process.getModuleByName(name).ensureInitialized()` | 동일 형식 |
| `Module.findSymbolByName(mod, name)` / `Module.getSymbolByName(mod, name)` | `Process.getModuleByName(mod).getSymbolByName(name)` (`null` 모듈은 `Module.getGlobalExportByName`) | 동일 형식 |
| 정적 `Module.enumerateExports/Imports/Symbols/Ranges(name)` | `Module` 인스턴스 메서드 (`Process.getModuleByName(name).enumerateExports()`) | 동일 형식 |
| `Memory.readU32(p)`, `Memory.readUtf8String(p)`, `Memory.writeU32(p, v)` … | `p.readU32()`, `p.readUtf8String()`, `p.writeU32(v)` (NativePointer 메서드) | `Frida 16 전용 API 사용 (Memory.readUtf8String) → NativePointer 메서드(ptr.readU32() 등) 사용` |
| `Process.enumerateModulesSync()` 등 `*Sync()` 변형 | 배열을 반환하는 `Process.enumerateModules()` | `Frida 16 전용 API 사용 (enumerateModulesSync) → 배열을 반환하는 enumerate*() 호출로 변경 권고` |
| 콜백형 열거 `Process.enumerateModules({onMatch, onComplete})` | 배열 반환 호출 (`Memory.scan` 만 콜백 유지, `Memory.scanSync` 추가) | `Frida 16 전용 API 사용 (콜백형 enumerateModules) → Process.enumerateModules() 배열 사용` |
| 내장 `Java`/`ObjC`/`Swift` 전역 | 브리지 번들 로드 (10절) | 런타임 `ReferenceError: 'Java' is not defined` → 10절 규칙 |

- QuickJS(기본 런타임, `Script.runtime === "QJS"`)에 없는 전역: `TextDecoder`, `TextEncoder`, `atob`, `btoa`, `fetch`, `structuredClone`. lint 메시지
  `GumJS 미지원 전역 ({name}) → NativePointer 읽기 API 또는 수동 변환 사용`. 바이트는 `readUtf8String`/`readByteArray` + 수동 변환 또는 `hexdump()` 로 다룬다.
  고전 스크립트는 최상위 `await` 와 `import` 문을 허용하지 않는다 (ESM 번들로 작성).
- `recv(...).wait()` 는 브리지 로더 전용이다. 스크립트에서 쓰면 lint 경고 `recv().wait() 사용 → JS 스레드 차단, 브리지 로더 외 사용 비권장`.
- 그 밖의 17.x 규칙: `Interceptor.attach(target, {onEnter, onLeave})` 의 `retval` 객체는 재사용되므로 보관하려면 `ptr(retval.toString())` 으로 복사, `Java.perform`
  은 앱 클래스 로더가 준비될 때까지 실행을 미루므로 spawn 직후에도 안전, `Java.androidVersion` 은 `Java.available` 확인 뒤에만 읽는다.
- 호스트 `frida` 와 기기 `frida-server` 는 같은 버전(17.x, 권장 동일 패치 버전)이어야 한다. `hooks.version_policy`(`warn` 기본)는 `hello.fridaVersion` 을 호스트
  버전과 부착할 때마다 비교해 `strict` 면 오류, `warn` 이면 경고와 `version_match: false`, `ignore` 면 로그만 남긴다 (`warn`·`ignore` 는 같은 서버 버전에 다시 부착할 때 문구를 반복하지 않음,
  `hooks restart` 로 새 세션을 시작하면 다시 남김).

## 10. 브리지 (Java / ObjC / Swift)

| 레시피 (`hooks.bridges`) | 동작 | 적합한 경우 |
|---|---|---|
| `lazy` (기본) | 머리말 `bridges` 에 허용된 전역(`Java`/`ObjC`/`Swift`)에 접근자를 설치한다. 첫 접근에서 스크립트가 `frida:load-bridge` 메시지를 보내고 호스트가 번들 본문을 `frida:bridge-loaded` 로 즉시 응답해 `Script.evaluate` 로 평가한다 (frida REPL 과 같은 규약). 실제로 쓰는 브리지만 로드된다 | 대부분의 스크립트. `typeof Java` 처럼 전역을 읽기만 해도 로드가 일어나므로 상태 확인은 `xr.bridgeState` 로 |
| `prepend` | 선언된 번들을 `(function () { <번들> Object.defineProperty(globalThis, 'Java', { value: bridge }); })();` 로 스크립트 앞에 결합한다 (Java 번들 약 237 KB, 3줄 추가) | 지연 로더의 `recv().wait()` 가 부담스러운 환경, 가장 단순한 경로 |
| `none` | 아무것도 넣지 않는다 | 번들을 스스로 포함한 ESM 번들(`npm install frida-java-bridge` + `frida-compile`), 네이티브 전용 스크립트(`bridges: none`) |

- 번들 출처: `hooks.bridges_dir`(`java.js`/`objc.js`/`swift.js` 를 담은 디렉터리) → 패키지 내장 사본 `xraygun/hooks/bridges/`(frida-tools 14.13.1 의
  frida-java-bridge 7.0.13·frida-objc-bridge 8.0.6·frida-swift-bridge, `MANIFEST.json` 의 sha256 검증, 불일치 시 `브리지 번들 해시 불일치: {file} → 패키지 재설치 권고`)
  → 설치된 `frida_tools/bridges/` → 없으면 `브리지 번들 없음 → 패키지 재설치 또는 hooks.bridges_dir 지정` (`none` 으로 동작). `xraygun doctor` 의 `브리지 번들` 행에
  버전·출처가 표시된다. 내장 사본의 라이선스는 `xraygun/hooks/bridges/COPYING` (LGPL-2.0-or-later WITH WxWindows-exception-3.1).
- 머리말 `bridges` 는 제공·결합할 번들을 고른다 (`auto`: android → `java`, ios → `objc, swift`). iOS 대상에 `java` 를 적으면 lint 오류.
- 런타임 `ReferenceError: '(Java|ObjC|Swift)' is not defined`: `bridges: none` 으로 적용된 스크립트면 `lazy` 로 한 번 자동 재적용하고
  `{Java|ObjC|Swift} 브리지 미탑재 스크립트 → 로더가 브리지 자동 주입 (Frida 17 호환 모드): {name}` 을 남긴다. 이미 `lazy`/`prepend` 였으면 스크립트 상태 `오류`
  (`브리지 미탑재 ({name}) → hooks.bridges 설정 확인 (현재 {mode})`).
- ESM 번들: `frida-compile` 출력(첫 줄 U+1F4E6 마커)은 그대로 `create_script` 에 전달된다. 머리말 대신 사이드카 `<파일>.js.json`, 파라미터는
  `recv("xraygun:init", function (m) { … })` 으로 받는다. 번들 안에서 메시지 규약(7절)을 직접 지켜야 하며 `xr` 프리루드는 제공되지 않는다.
- 스크립트의 가상 파일 이름은 `/xraygun/<이름>.js` 이며 런타임 오류의 줄 번호는 프리루드 길이(`line_offset`)만큼 되돌려 사용자 줄 번호로 표시된다.

## 11. 템플릿 (xraygun hooks new)

```bash
xraygun hooks new NAME [--platform android|ios|both] [--items ID,...] [--mode custom|observe] [--template basic|java-method|objc-method|native-export]
```

| 템플릿 | 머리말 채움 | 골격 |
|---|---|---|
| `basic` | `name`, `platforms`(`--platform`, 기본 both), `mode`(`--mode`, 기본 custom), `items`(`--items`), `autorun: true`, `bridges: auto`, `description: 설명 작성 필요 (…)` | `xr.log("info", "스크립트 시작")`, 주석 처리된 `xr.evidence(...)` 예, `xr.progress("hooked", { hooked: 0, failed: 0 })` |
| `java-method` | basic + `platforms: android`, `bridges: java` | `Java.perform` 안에서 `xr.javaUse("__CLASS__")` → `xr.hookAll(C, "__METHOD__", …)` → `xr.evidence("__CLASS__.__METHOD__", args, { ret, tags: ["__TAG__"], backtrace: xr.bt() })` → `xr.progress("hooked", …)` |
| `objc-method` | basic + `platforms: ios`, `bridges: objc` | `ObjC.available` 확인 → `xr.objcHook("__CLASS__", "- __SELECTOR__", …)` → `xr.evidence("__CLASS__ __SELECTOR__", [xr.objcStr(args[2])], …)` |
| `native-export` | basic + `bridges: none` | `xr.cHook(null, "__EXPORT__", …)` (모듈 null → 전역 내보내기 검색), 문자열 인자는 `readUtf8String` 으로 |

생성 직후 `__CLASS__`/`__METHOD__`/`__SELECTOR__`/`__EXPORT__`/`__TAG__` 자리와 `description` 을 채우고 `xraygun hooks lint` 를 통과시킨다. `basic` 은 그대로
lint 를 통과하지만 `java-method`·`objc-method`·`native-export` 는 코드 자리표시자를 채우기 전까지 오류 `템플릿 자리표시자 미치환: {token} → 실제 값으로 교체 후 재검사`
다 (문자열이라 구문 오류는 아니지만 아무것도 관측하지 않는 스크립트가 자동 적용되는 것을 막는 규칙, 설계 결정 B73). lint 오류가 있는 스크립트는 autorun·플러그인
요청·재부착의 자동 적용에서 제외된다 (`자동 적용 제외 (lint 오류 {n}건): {name} → xraygun hooks lint 로 확인`; `hooks load` 는 422). 이름은 `[a-z][a-z0-9_]{1,63}` 이며
이미 있는 파일은 덮어쓰지 않는다.

## 12. 작성 예제 1: Android Java 메서드 관측 (STORAGE-01)

`hooks/prefs_sensitive_keys.js` — `SharedPreferences.Editor.putString/putStringSet` 호출을 관측해 민감 키 이름이면 `sensitive` 태그를 붙이고 STORAGE-01 에
`review` 판정 메시지를 1회 보낸다. 프리루드 API 만 쓰며 반환값을 바꾸지 않는다 (`xraygun hooks lint` 통과 확인본).

```js
// @xraygun name: prefs_sensitive_keys
// @xraygun platforms: android
// @xraygun mode: custom
// @xraygun items: STORAGE-01
// @xraygun tests: MASTG-TEST-0287
// @xraygun autorun: true
// @xraygun bridges: java
// @xraygun params: {"keys": ["token", "password", "pin", "secret"]}
// @xraygun description: SharedPreferences 민감 키 저장 호출 관측, STORAGE-01 review 판정 메시지 송신 (xr.* 프리루드만 사용)
(function () {
  const P = xr.params || {};
  const KEYS = Array.isArray(P.keys) ? P.keys.map(function (k) { return String(k).toLowerCase(); }) : ["token", "password"];

  function sensitiveKey(key) {
    const k = String(key).toLowerCase();
    return KEYS.some(function (hint) { return k.indexOf(hint) >= 0; });
  }

  Java.perform(function () {
    const Editor = xr.javaUse("android.app.SharedPreferencesImpl$EditorImpl");
    if (Editor === null) { xr.progress("unsupported", { detail: "SharedPreferencesImpl$EditorImpl 미발견" }); return; }
    let hooked = 0;
    for (const method of ["putString", "putStringSet"]) {
      hooked += xr.hookAll(Editor, method, function (args) {
        if (xr.ratelimit("prefs", 20) === false) { return; }
        const key = String(args[0]);
        const tags = sensitiveKey(key) ? ["prefs-write", "sensitive"] : ["prefs-write"];
        xr.evidence("android.app.SharedPreferencesImpl$EditorImpl." + method, [key, args[1]],
                    { tags: tags, test: "MASTG-TEST-0287", backtrace: xr.bt() });
        if (tags.length === 2 && xr.once("verdict:" + key)) {
          xr.verdict("STORAGE-01", "review", "민감 키 " + key + " SharedPreferences 저장 호출 관측 → 저장 값 암호화 여부 수동 확인",
                     { test: "MASTG-TEST-0287", evidence: [method + "(" + key + ")"] });
        }
      });
    }
    xr.progress("hooked", { hooked: hooked, failed: hooked > 0 ? 0 : 1 });
  });
})();
```

동작 흐름: `xraygun serve` 시작 → 내장 체크리스트의 STORAGE-01 에는 `hook.observe` 스펙(`storage_writes_android`·`storage_writes_ios`·`keychain_access_ios`,
주기 20초, `absent_status: pass`)이 이미 있으므로 엔진이 그 스펙의 `scripts` 에 이름을 추가
(`사용자 스크립트 자동 연결: prefs_sensitive_keys → STORAGE-01 (hook.observe, 기존 스펙에 추가)`) → 부착 시 자동 적용 → 앱에서 로그인 수행 → `putString("auth_token", …)` 관측 →
`verdict{review}` 수신 → 2초 안에 STORAGE-01 행 재평가 → 상세 패널의 `후킹 관찰` 에 `[hh:mm:ss] 신규 android.app.SharedPreferencesImpl$EditorImpl.putString(auth_token, <masked:28>) [prefs-write, sensitive]`
줄과 백트레이스가 표시된다. 값 자체는 두 단계 마스킹을 거쳐 `<masked:N>` 으로만 남는다. 키 이름 목록은 `xraygun.yaml` 의 `hooks.params.prefs_sensitive_keys.keys`
로 바꿀 수 있다. 판정 기준: 행 판정은 스펙 스크립트가 STORAGE-01 에 보낸 `verdict` 상태와 태그 분류 결과(같은 스펙의 내장 스크립트가 남긴 `plaintext-sensitive`
취약 분류 포함)를 합친 최악값이다. `verdict` 가 (공동) 최악이면 그 최신 요약이 행 요약이 되고, 관측 증적이 더 나쁘면 증적이 판정을 정하며 `verdict` 는
`스크립트 판정(review) … (prefs_sensitive_keys) → 관측 증적(fail)이 우선` 증적 줄로 남는다 (사용자 스크립트의 `review` 가 내장 스크립트의 `fail` 을 가리지 않음, 설계 결정 B66).
따라서 `verdict` 로 행을 양호·확인필요에 묶어 둘 수는 없고 확정한 상태만 보낸다. `verdict` 가 없으면 기존 STORAGE-01
스펙의 태그 규칙(`fail_tags: [plaintext-sensitive]`, `prefs-write` 를 포함한 `review_tags`)·`absent_status: pass`·20초 주기로 평가된다. `hook.observe` 스펙이 없는
항목을 머리말 `items` 로 지목하면 새 스펙(`scripts: [이름]`, `absent_status: review`, 30초 주기)이 붙고 로그는 `… (hook.observe)` 로 끝난다.

## 13. 작성 예제 2: iOS Objective-C 메서드 관측 (STORAGE-03)

`hooks/appgroup_writes.js` — App Group 공유 컨테이너 조회(`-[NSFileManager containerURLForSecurityApplicationGroupIdentifier:]`)와 그 경로 아래
`NSData` 파일 기록을 관측해 민감 추정 파일 이름이면 STORAGE-03 에 `review` 판정 메시지를 보낸다 (`xraygun hooks lint` 통과 확인본). 내장 체크리스트의
STORAGE-03 `hook.observe` 는 Android 스크립트(`external_storage_android`)만 지정하므로 iOS 대상에서는 `대상 플랫폼용 스크립트 없음` skip 행이 보인다. 이 스크립트를
저장하면 자동 연결이 기존 스펙의 `scripts` 에 이름을 더하므로(`사용자 스크립트 자동 연결: appgroup_writes → STORAGE-03 (hook.observe, 기존 스펙에 추가)`) iOS 에서도
그 행이 평가된다.

```js
// @xraygun name: appgroup_writes
// @xraygun platforms: ios
// @xraygun mode: custom
// @xraygun items: STORAGE-03
// @xraygun tests: MASTG-TEST-0200
// @xraygun autorun: true
// @xraygun bridges: objc
// @xraygun params: {"hints": ["token", "password", "pin", "secret"]}
// @xraygun description: App Group 공유 컨테이너 파일 기록 관측, STORAGE-03 review 판정 메시지 송신 (xr.* 프리루드만 사용)
(function () {
  const P = xr.params || {};
  const HINTS = Array.isArray(P.hints) ? P.hints.map(function (h) { return String(h).toLowerCase(); }) : ["token", "password"];
  if (ObjC.available === false) { xr.progress("unsupported", { detail: "ObjC 런타임 없음" }); return; }

  function sensitivePath(path) {
    const lower = path.toLowerCase();
    return HINTS.some(function (hint) { return lower.indexOf(hint) >= 0; });
  }

  let hooked = 0;
  const groupListener = xr.objcHook("NSFileManager", "- containerURLForSecurityApplicationGroupIdentifier:", function (args, ret) {
    xr.evidence("-[NSFileManager containerURLForSecurityApplicationGroupIdentifier:]", [xr.objcStr(args[2])],
                { ret: xr.objcStr(ret), tags: ["appgroup"] });
  });
  if (groupListener !== null) { hooked += 1; }

  for (const sel of ["- writeToFile:options:error:", "- writeToFile:atomically:"]) {
    const listener = xr.objcHook("NSData", sel, function (args) {
      const path = xr.objcStr(args[2]);
      if (path.indexOf("/Shared/AppGroup/") < 0) { return; }
      if (xr.ratelimit("appgroup-write", 20) === false) { return; }
      const sensitive = sensitivePath(path);
      const tags = sensitive ? ["appgroup", "file-write", "sensitive"] : ["appgroup", "file-write"];
      xr.evidence("-[NSData " + sel.slice(2) + "]", [path], { tags: tags, test: "MASTG-TEST-0200" });
      if (sensitive && xr.once("verdict:" + path)) {
        xr.verdict("STORAGE-03", "review", "App Group 공유 컨테이너에 민감 추정 파일 기록 " + path + " → 공유 대상 앱·암호화 여부 수동 확인",
                   { test: "MASTG-TEST-0200", evidence: [path] });
      }
    });
    if (listener !== null) { hooked += 1; }
  }
  xr.progress("hooked", { hooked: hooked, failed: 3 - hooked });
})();
```

ObjC 훅의 `args` 는 네이티브 포인터 배열이므로 객체 인자는 `xr.objcStr` 로 읽고, 원시값(정수·BOOL) 인자는 `args[n].toInt32()` 처럼 포인터 API 로 읽는다.
`xr.objcHook` 은 `Interceptor.attach` 이므로 같은 구현(IMP)을 공유하는 클래스 클러스터(`NSString`/`__NSCFString` 등)에서는 한 번만 붙인다. Swift 전용 API
(CryptoKit, Swift 전용 SDK 파사드)는 ObjC 런타임을 거치지 않아 보이지 않는다 (18절).

## 14. 검증 (xraygun hooks lint)

```bash
xraygun hooks lint                                 # 프로젝트 hooks/ 전체
xraygun hooks lint hooks/my_prefs.js other.js      # 파일 지정 (프로젝트 밖 파일도 가능)
xraygun hooks lint --builtin                       # 내장 카탈로그까지 (59개)
xraygun hooks lint --json                          # [{name, path, ok, issues: [{level, line, message}], sha256}]
```

기본 대상은 프로젝트 `hooks/` 의 활성 스크립트뿐이다(`--demo` 는 시연 프로젝트의 `custom_demo.js` 하나). 내장 카탈로그(59개)는 패키지 시험에서 검증되므로 기본
검사에 넣지 않으며 `--builtin` 으로 포함한다. 파일·`--builtin`·`--json` 을 지정하지 않은 검사는 끝 줄에 `내장 스크립트 59개는 검사 대상 아님 → 포함 검사: xraygun hooks lint --builtin`
을 붙여 범위를 알린다. 구문 검사용 `frida.attach(0)` 시스템 세션(드라이버)은 검사가 끝나면 오류 유무와 무관하게 닫힌다.

검사 단계: (1) 머리말 해석 (`머리말 키 알 수 없음: {key}`, `items 형식 오류: {value}`, 알 수 없는 항목 ID 경고), (2) 종류 판별 — ESM 번들은 구문 단계를 건너뛰고
`ESM 번들 → 프리루드 미적용, 메시지 스키마 직접 준수 필요` 정보 표시, (3) 고전 스크립트는 `frida.attach(0).compile_script` (시스템 세션, QuickJS 컴파일만, 로드 없음)로
구문 검사 → `훅 스크립트 구문 오류 {file}:{line} → {message}`; frida 가 없거나 `attach(0)` 이 불가한 호스트(Windows 등)에서는
`구문 검사 생략 (frida.attach(0) 불가: {reason}) → 정규식 검사만 수행` 경고 후 계속, (4) Frida 16 → 17 휴리스틱과 GumJS 미지원 전역 (9절), (5) `mode: observe` 의
`xr.finding(`/`xr.verdict(`/`"kind": "finding"` 사용 → 오류 `관측 스크립트는 finding/verdict 송신 불가 → mode: custom 또는 probe 지정`, (6) 브리지·플랫폼 일관성,
(7) `recv().wait()` 경고, (8) 코드 줄의 템플릿 자리표시자(`__CLASS__` 등 `__대문자__` 토큰; 주석과 `__XRAYGUN__`·`__BRIDGE_GLOBALS__` 제외) → 오류
`템플릿 자리표시자 미치환: {token} → 실제 값으로 교체 후 재검사` (`LINT_RULES_VERSION = 3`, 캐시 키). 오류가 하나라도 있으면 종료 코드 1.

```
$ xraygun hooks lint tests/fixtures/hooks/*.js
bad_script:3: 오류: 훅 스크립트 구문 오류 bad.js:3 → SyntaxError: function name expected
esm_bundle:1: 정보: ESM 번들 → 프리루드 미적용, 메시지 스키마 직접 준수 필요
module16:6: 경고: Frida 16 전용 API 사용 (Module.findExportByName) → Process.getModuleByName(...).findExportByName 또는 Module.findGlobalExportByName 로 변경 권고
module16:9: 경고: Frida 16 전용 API 사용 (Memory.readUtf8String) → NativePointer 메서드(ptr.readU32() 등) 사용
module16:11: 경고: Frida 16 전용 API 사용 (enumerateModulesSync) → 배열을 반환하는 enumerate*() 호출로 변경 권고
module16:12: 경고: GumJS 미지원 전역 (TextDecoder) → NativePointer 읽기 API 또는 수동 변환 사용
module16:13: 경고: recv().wait() 사용 → JS 스레드 차단, 브리지 로더 외 사용 비권장
noheader:-: 경고: 머리말 없음 → 기본값 적용 (mode=custom, bridges=auto)
observe_finding:6: 오류: 관측 스크립트는 finding/verdict 송신 불가 → mode: custom 또는 probe 지정
ok_script: 정상
tla_script:3: 오류: 훅 스크립트 구문 오류 tla.js:3 → SyntaxError: expecting ';'
검사 7개: 오류 3개 → 수정 후 재검사
```

같은 검사가 서비스 시작 시, 입력 감시가 변경을 보았을 때, 그리고 모든 적용(load) 직전에 실행된다. 적용 요청의 lint 오류는 REST 422 `훅 스크립트 검증 실패` 와
`issues` 목록으로 돌아온다. `xraygun hooks list` 의 `검증` 열은 `정상 / 경고 N / 오류 N` 을 표시한다.

## 15. 자동 연결과 판정 규칙

자동 연결 (`Engine._autobind_hooks`, `hooks.autobind: true`, 엔진 시작 시 메모리에서만):

- 프로젝트 스크립트의 머리말 `items` 각 항목에 대해: 항목에 이미 `hook.observe` 스펙이 있으면 그 스펙의 `scripts` 목록에 이름을 추가하고, 없으면
  `hook.observe` 스펙(`params: {scripts: [이름], absent_status: review}`, `interval: 30`, `timeout: 30`)을 `item.checks` 에 덧붙인 뒤
  `사용자 스크립트 자동 연결: {script} → {item} (hook.observe)` 를 로그로 남긴다. 체크리스트에 없는 ID 는 `알 수 없는 항목 ID: {id} ({script}) → 머리말 items 확인` 1회.
- `method: manual` 이고 점검이 없던 항목은 그 세션 동안 `hybrid` 로 승격된다. 스펙이 `item.checks` 안에 있으므로 대시보드·TUI·리포트에 일반 행으로 보이고
  `xraygun items` 는 변경 전 체크리스트를 보여 준다 (파일은 수정하지 않음).
- 대상은 프로젝트의 observe·custom 모드 스크립트다. 내장 스크립트의 머리말 `items` 는 자동 연결 대상이 아니고(체크리스트 `hook.*` 스펙이 명시적으로 참조),
  probe·technique 스크립트의 `items` 는 판정 보류(5절)와 메시지 라우팅에만 쓰인다. 해당없음 항목은 건너뛰며, 이미 `hook.observe` 스펙이 있으면 로그는
  `사용자 스크립트 자동 연결: {script} → {item} (hook.observe, 기존 스펙에 추가)` 이다.

`hook.observe` 판정 (주기 실행마다 세션 버퍼 전체를 다시 평가, 멱등):

1. `ensure_loaded(scripts)` 로 적용 상태를 확인하고 `snapshot(scripts)` 을 읽는다. 적용 실패한 스크립트는 `[{name}] 적용 실패: …` 증적 줄, 전부 실패면 `오류`.
2. 후보 이벤트 = `items` 가 비어 있거나 이 항목을 포함하는 `evidence`/`finding` (`duration` 파라미터가 있으면 최근 구간만).
3. 이벤트별 분류 (먼저 맞는 규칙 적용): `finding` 의 status > `fail_tags` 일치 → `fail`
   (같은 세션 버퍼 어디든 `fail_tags_unless` 태그가 있으면 `review` 로 강등) > `patterns`(`api`·`args`·`ret` 정규식) 일치 → `pattern_status` > `review_tags` → `review`
   > `pass_tags` → `pass` > 그 외 → `other_status`(`review` 기본, `pass` 는 존재 기반 MASTG 테스트, `ignore`).
4. 행 판정 = 스펙 스크립트가 이 항목에 보낸 `verdict` 상태와 분류 결과를 합친 최악값(`fail > review > pass`). `verdict` 가 (공동) 최악이면 요약은 그 상태의 최신
   `verdict` 메시지이고, 관측 증적이 더 나쁘면 분류 요약이 앞서며 더 나은 `verdict` 는 증적 줄 `스크립트 판정({status}) {요약} ({script}) → 관측 증적({final})이 우선` 로
   남는다 (설계 결정 B66: `verdict` 는 행을 더 나쁘게만 만들 수 있다). `evidence_only: true` 면 항상 `review`.
5. 분류된 이벤트가 없으면(`other_status: ignore` 로 제외된 이벤트만 있는 경우 포함, `absent_summary` 의 `{n}` 은 그 제외 건수): 부착 시간이 `min_session_seconds`(기본 120초) 이상이고 세션에 이벤트가 하나라도 있으면 `absent_status`/`absent_summary`
   (기본 `관련 API 호출 미관측(세션 {s}초) → 기능 수행 후 재점검`), 아니면 `관찰 {s}초, 앱 이벤트 {n}건 → 세션 지속 후 재평가`(확인필요).
6. 요약 템플릿 `summary_fail/summary_review/summary_pass/absent_summary` 의 자리표시자: `{n}` 이벤트 수, `{k}` 해당 상태로 분류된 수, `{u}` 중복 제거 수,
   `{d}` 폐기 수(유입 상한·파일 상한으로 실제 버린 건수), `{e}` 버퍼 밖 수(링 버퍼에서 밀려났으나 jsonl 에 보존된 건수), `{s}` 부착 초, `{tags}` 상위 태그 3개,
   `{apis}` 상위 API 3개, `{scripts}`. `→` 가 없으면 기본 판단 절을 덧붙인다. `absent_status: pass` 의 `absent_summary` 판단 절은 `이상 없음` 처럼 단정할 수 없다
   (검증기가 없음·미사용·미적용·정상·안전·양호 끝맺음을 거부): 미관측은 점검자가 그 기능을 수행하지 않았을 가능성을 포함하므로
   `… 미관측(세션 {s}초) → 수행한 기능 범위에서 … 미확인, … 수행 후 재평가` 형태로 쓴다.

전제 조건: 서비스 비활성 → `skip`(`후킹 서비스 비활성(hooks.enabled: false) → 후킹 점검 미수행`), 서비스 오류 → `오류`, 스펙 `scripts` 가 전부 다른 플랫폼용(양 플랫폼
항목에 한쪽 플랫폼 스크립트만 지정, 내장 체크리스트의 STORAGE-03·PLATFORM-12/15/16·CODE-12 iOS 행)이면 `skip`(`{플랫폼} 대상 스크립트 없음 (스펙 scripts: …) →
{플랫폼} 는 howto 의 수동 절차로 점검`; 존재하지 않는 참조만 `오류`), 미부착 상태에 버퍼가 비어 있으면 `skip`
(`후킹 세션 미부착({state_ko}: {detail}) → 부착 후 재평가`; 항목은 `미점검` 유지), 분리됐어도 버퍼가 있으면 계속 평가(`세션 분리(…) → 분리 전 관측 버퍼로 평가`),
부착 직후 종료(`startup_terminated`)면 `확인필요`(RESILIENCE-10/19 참조), 우회 스크립트 보류(5절). 증적 줄 형식: 첫 줄 `집계 시작 … | 세션 … | 관측 {s}초 | 이벤트 {n}건
(중복 제거 {u}건, 폐기 {d}건, 버퍼 밖 {e}건 (파일 보존))`(버퍼 밖 절은 링 버퍼에서 밀려난 이벤트가 있을 때만), 복원 시 `복원 세션 {old} 포함 ({n}건)`, 이벤트 `[hh:mm:ss] 복원 신규 api(args) → ret [tags] ×count`(`복원`·`신규` 는 해당할 때만) + 들여쓴 백트레이스 3줄,
마지막 줄 `증적 파일: hooks/{session}/{script}.jsonl`. `data` 에는 `session_id, restored_from, scripts, events, unique, dropped, counts, tags, bypass_active,
signals, files` 가 실린다.

## 16. 세션 복원·재시작·병합

- 세션 id 는 첫 부착 시 `hk-<YYYYmmdd-HHMMSS>-<pid>` 로 정해지고 attach 모드 재부착은 같은 id 를 유지한다 (`session.json` 의 `attachments[]`).
  증적 디렉터리 `evidence_dir/hooks/<세션 id>/`: `session.json`(schema `xraygun.hooks/1`: package, device, platform, started, attached_seconds, skew_ms,
  restored_from, attachments, timeline), `<스크립트>.jsonl`(마스킹된 이벤트 1줄씩; 중복 병합 건수는 100회 단위마다 즉시, 그 사이 변화는 10초 주기와 세션 종료 시
  `evidence_count` 줄로, 이전 세션에서 이월한 파일의 새 경로는 `evidence_path` 줄로 기록), `<스크립트>.log`, `<스크립트>/<seq:06d>_<파일명>`, `crash_<ts>.txt`(1 MiB 이하), `lint-cache.json`(hooks/ 바로 아래). 오래된 세션
  디렉터리는 서비스 시작 때 최신 `hooks.keep_sessions`개(기본 20, 1–1000)만 남기고 삭제한다. 상태 파일이 참조하는 세션(지정 증적, 현재 점검 결과), 앱·기기별
  복원 후보(`hooks.restore_hours` 안의 최신 3개), 최신 세션의 직전 복원 원본, 남는 세션의 파일 증적이 아직 가리키는 원본 세션은 개수와 무관하게 보존한다
  (`오래된 후킹 세션 정리: {n}개 (최신 {keep}개 유지, 증적·복원 참조 세션 {m}개 보존)`). 새 세션으로 이월되는 것은 버퍼에 남은 이벤트(스크립트별 최신
  `hooks.max_events`건)와 그 파일 증적이다. 그보다 오래된 이벤트는 원본 세션에만 있고 함께 삭제되므로, 계속 남겨야 하면 `hooks pin` 으로 지정한다.
  하드 링크를 지원하지 않는 파일 시스템에서는 파일 증적을 세션당 256 MiB 까지 복사하며, 넘는 파일의 원본 세션은 그 이벤트가 버퍼에서 밀려날 때까지 남는다.
  상태 파일을 읽지 못하면 그 시작에서는 아무 세션도 지우지 않고(`후킹 세션 정리 오류: … → 이번 시작은 정리 생략`), 손상된 상태 파일의 보존본(`.bak`)이 있으면
  그때까지 시작한 세션을 모두 남긴다. `.bak` 에서 필요한 내용을 확인한 뒤 지우면 다시 개수대로 정리한다.
  상태 파일은 프로젝트마다 따로이므로 여러 프로젝트가 같은 `evidence_dir` 를 쓰지 않는다(다른 프로젝트가 참조하는 세션은 알 수 없음).
- 복원: 서비스 시작(`xraygun serve` 재시작, `hooks run`)에서 `hooks.restore_hours`(기본 24, 0 이면 비활성) 안에 시작된 같은 패키지·같은 기기의 가장 최근
  세션을 찾아 jsonl 을 버퍼에 재생한다 (`후킹 관측 복원: 세션 {old}, 이벤트 {n}건 ({age}시간 전) → 새 세션 {new} 에 병합`). 복원 이벤트는 시각 뒤 `복원` 표시,
  `signals.restored_seconds` 가 부착 시간에 합산되어 부재 기반 판정의 기준이 유지되고 상태의 `restored_from`·`counts.restored` 로 확인한다. 설정 파일 수정 뒤
  서버를 다시 시작해도 그날의 관측이 사라지지 않는다.
- 복원 시점·병합 체인: 복원은 서비스 시작 직후(앱 대기 중에도) 이루어지며 `target.device` 가 비어 있으면 같은 패키지의 최신 세션(기기 무관)을, 지정돼 있으면
  같은 기기의 세션을 고른다(최신 3개 후보, 이벤트 없는 세션은 건너뜀). 첫 부착에서 새 세션 id 가 정해지면 복원·병합한 이벤트가 새 세션의 `<스크립트>.jsonl` 에도
  기록되고 `file` 증적도 부착 뒤 배경 작업으로 새 세션 디렉터리에 이월되어(하드 링크, 불가하면 복사) 다음 복원은 체인을 따라가지 않는다. `session.json` 의 `attached_seconds` 는 누적값(이 세션의 `live_seconds` + 복원·병합 세션의 `restored_seconds`),
  `merged_sessions` 는 버퍼에 병합된 세션 목록이며 부착 중 주기적으로 갱신된다. 같은 초에 재시작하면 세션 id 에 `-n` 접미사가 붙는다.
- 이벤트 참조(`hooks pin SEQ --session ID`, REST `<세션>:<seq>`): 세션을 생략하거나 현재 세션이면 버퍼에서, 다른 세션이면 그 세션의 jsonl 에서 찾는다.
  증적 지정은 항상 세션을 붙여 저장한다. 첫 부착 전(앱 대기 중)에 복원된 이벤트를 대시보드에서 지정하면 원본 세션의 참조로 저장된다.
- 유입 상한: 스크립트별 초당 500건(순간 1000건)을 넘는 `evidence`·`log`·`file`·원시 `send()`·console 메시지는 버린다(`counts.dropped`, 로그 1회
  `후킹 이벤트 유입 과다 ({script}: 초당 500건 초과) → 초과분 폐기`; `hello`·`progress`·`finding`·`verdict` 는 예외). `<스크립트>.jsonl`·`.log` 는 파일당 64 MiB,
  `file` 증적은 세션당 256 MiB 까지 기록한다(초과 시 파일 기록만 중단, 버퍼 축적은 계속, 로그 1회). 핫 패스는 `xr.ratelimit` 로 미리 줄인다.
  링 버퍼에서 밀려난 이벤트는 폐기가 아니라 `counts.evicted` 로 따로 세며(세션 디렉터리가 정리되기 전까지 jsonl 에 남아 증적 참조 조회·`hooks pin` 에서 읽힘) `hook.observe` 증적 첫 줄에
  `버퍼 밖 N건 (파일 보존)` 으로 표시된다. `폐기 {d}건` 은 실제 유실만 뜻한다.
- 부재 판정 근거: 플러그인이 보는 `events_total` 은 앱 동작에서 나온 `evidence`·`finding`·`verdict` 만 세고(복원 포함) `hello`·`progress`·`log` 는 세지 않는다
  (`hooks status` 의 관찰 건수는 버퍼 전체).
- 재시작 (`xraygun hooks restart`, `POST /api/hooks/restart`, 대시보드 `재시작`): 이전 세션의 연결 항목을 `hook-end` 로 한 번 평가하고 스크립트를 해제한 뒤 버퍼를
  비우고(복원 없음) 새 세션 id 로 다시 부착한다 (`후킹 세션 재시작: 새 세션 {new} (이전 관측 버퍼 초기화, 증적은 hooks/{old}/ 에 보존)`). 앱 데이터를 초기화하거나
  다른 계정으로 다시 시작할 때 쓴다.
- 병합 (`xraygun hooks import SESSION_ID`, `POST /api/hooks/import {"session"}`): 지정한 이전 세션의 관측을 현재 버퍼에 합친다
  (`후킹 관측 병합: 세션 {id}, 이벤트 {n}건 → 현재 세션 {cur}`; 404 `복원할 후킹 세션 없음`, 409 `패키지 불일치: {pkg} ≠ {target}`). 현재 세션·이미 병합된 세션은
  409 `이미 병합된 후킹 세션: {id}`, 병합 체인이 겹치는 세션은 409 `이미 병합된 후킹 세션 포함: … → 겹치지 않는 세션만 병합 가능` 으로 거부하며 세션 id 는
  `hk-YYYYmmdd-HHMMSS-pid[-n]` 형식만 받는다(디렉터리 탈출 불가).
- 항목 초기화(`xraygun set ITEM pending`, TUI `u`, 대시보드 초기화)는 플러그인 상태(`since`, `seen`, 라우팅 디바운스)만 비우고 관측 버퍼는 유지한다.
  다음 평가가 같은 버퍼로 같은 판정을 돌려주므로 "관측을 지우고 다시 보기" 는 `hooks restart` 로 한다.
- 수동 지정 증적: `xraygun hooks pin SEQ --item ID [--session ID] [--note TEXT]` 는 이벤트 `<세션>:<seq>` 를 항목의 `pinned` 목록에 넣는다 (대시보드 후킹 패널의
  `증적 지정…` 버튼과 같음). 집계·초기화에도 유지되며 리포트의 `수동 지정 증적` 줄로 남는다. 세션을 재시작하면 이전 세션 이벤트는 `--session` 으로 지정해야 찾는다.


## 17. 내장 스크립트 카탈로그와 태그

내장 스크립트 59개(Android 31, iOS 28; 관측 57, 프로브 2)는 패키지 데이터 `xraygun/hooks/builtin/*.js` 로 제공되며 `xraygun hooks list --builtin` 으로 나열한다.
우회(technique) 스크립트는 제공하지 않는다. 체크리스트의 `hook.observe` 스펙은 아래 태그를 `fail_tags`/`review_tags`/`pass_tags`/`fail_tags_unless` 로 참조하고,
`hook.probe` 스펙은 `hook_detection_probe_<platform>` 을 참조한다. 공통 태그: `sensitive`(마스킹된 값이 스크립트 안의 민감 패턴에 일치), `raw`(규약 없는 `send()` 페이로드),
`unsupported`(이 OS 버전에 API 없음). 각 스크립트의 설명과 문서화된 파라미터는 파일 머리말(`description`, `params`)과 `xraygun hooks list --builtin --json` 에서 읽는다.
아래 표의 행은 `python scripts/validate_checklist.py --hooks-table` 의 출력(머리말 `platforms`·`mode`·`items` 와 검증기 `SCRIPT_TAGS` = 내장 스크립트 시험의 태그 어휘)이며
`tests/test_checklist_patterns.py` 가 문서와 대조하므로 스크립트의 태그·머리말을 바꾸면 표도 다시 생성한다.

| 스크립트 | 플랫폼 | 모드 | 연결 항목 (머리말 items) | 송신 태그 |
|---|---|---|---|---|
| `accessibility_android` | android | observe | PLATFORM-16, PLATFORM-15 | `a11y-setting`, `hierarchy`, `overlay-protection`, `sensitive-view-not-protected`, `unsupported` |
| `biometric_android` | android | observe | AUTH-04, AUTH-05, AUTH-06, CRYPTO-12 | `biometric`, `cryptoobject`, `device-credential`, `invalidate-false`, `invalidate-true`, `no-confirmation`, `no-cryptoobject`, `validity-positive` |
| `clipboard_android` | android | observe | PLATFORM-03 | `clipboard`, `is-sensitive-flag`, `sensitive` |
| `crypto_params_android` | android | observe | CRYPTO-01, CRYPTO-02, CRYPTO-03, CRYPTO-04, CRYPTO-08, STORAGE-04, CRYPTO-12 | `asymmetric`, `broken-alg`, `cipher`, `ecb`, `ecb-default`, `insecure-random`, `iv-fixed`, `iv-reuse`, `iv-seen`, `key-multiuse`, `keystore-param`, `provider-explicit`, `raw-key`, `secure-random`, `weak-hash` |
| `debugger_detection_android` | android | observe | RESILIENCE-18 | `dbg-check`, `dbg-check-api`, `dbg-check-fork`, `dbg-check-procfs`, `dbg-check-ptrace`, `dbg-check-timing` |
| `deeplink_android` | android | observe | PLATFORM-01 | `deeplink`, `parsed`, `webview-redirect` |
| `emulator_detection_android` | android | observe | RESILIENCE-04 | `emu-check`, `emu-check-file`, `emu-check-generic`, `emu-check-gl`, `emu-check-package`, `emu-check-prop`, `emu-check-telephony` |
| `enforced_update_android` | android | observe | CODE-04 | `in-app-update`, `store-redirect` |
| `external_storage_android` | android | observe | STORAGE-03 | `app-specific`, `external`, `external-sensitive`, `shared` |
| `hook_detection_probe_android` | android | probe | RESILIENCE-10, RESILIENCE-19 | `probe-callback` |
| `identifiers_android` | android | observe | PRIVACY-04 | `account`, `advertising-id`, `hardware-id`, `install-id`, `lat-ignored` |
| `implicit_intents_android` | android | observe | PLATFORM-07 | `explicit`, `implicit`, `mutable-pi`, `no-permission`, `sensitive-extra` |
| `intent_results_android` | android | observe | CODE-12 | `dotdot`, `path-separator`, `path-traversal-sink`, `result-intent` |
| `logging_android` | android | observe | STORAGE-07, RESILIENCE-13 | `log`, `marker`, `pii-candidate`, `sensitive`, `verbose` |
| `network_apis_android` | android | observe | NETWORK-01, NETWORK-03, AUTH-02 | `auth-header`, `cleartext`, `connect`, `loopback`, `plain-socket`, `proxy-set`, `url`, `weak-tls` |
| `notifications_android` | android | observe | PLATFORM-12 | `notification`, `private-visibility`, `sensitive` |
| `permissions_android` | android | observe | PRIVACY-01 | `permission-request`, `rationale`, `sdk-caller` |
| `pinning_observe_android` | android | observe | NETWORK-06 | `pin-config`, `pin-fail`, `pin-ok` |
| `root_detection_android` | android | observe | RESILIENCE-01 | `root-check`, `root-check-exec`, `root-check-file`, `root-check-generic`, `root-check-native`, `root-check-package`, `root-check-prop` |
| `screen_lock_android` | android | observe | CRYPTO-13 | `screen-lock-check` |
| `screenshot_flags_android` | android | observe | PLATFORM-13 | `secure-cleared`, `secure-set` |
| `sdk_data_android` | android | observe | PRIVACY-09 | `marker`, `pii-pattern`, `sdk-call` |
| `storage_writes_android` | android | observe | STORAGE-01 | `crypto-op`, `encoding-op`, `encrypted-prefs`, `file-create`, `plaintext`, `plaintext-sensitive`, `prefs-write`, `sqlite-write` |
| `strictmode_android` | android | observe | RESILIENCE-13 | `strictmode` |
| `text_fields_android` | android | observe | PLATFORM-11 | `card-field`, `input-type`, `no-suggestions`, `password`, `unmasked`, `unmasked-toggle` |
| `trust_eval_android` | android | observe | NETWORK-04, NETWORK-06 | `accept-all`, `custom-tm`, `hostname-verifier-true`, `proceed`, `trust-eval` |
| `webview_bridge_android` | android | observe | PLATFORM-08 | `bridge`, `message-listener` |
| `webview_cleanup_android` | android | observe | PLATFORM-09 | `cleanup`, `no-cleanup-at-destroy`, `storage-on` |
| `webview_debug_android` | android | observe | RESILIENCE-16 | `debug-conditional`, `debug-enabled` |
| `webview_settings_android` | android | observe | PLATFORM-09 | `content-access`, `content-access-combo`, `content-load`, `file-access`, `file-access-combo`, `file-load`, `file-url-access`, `js-on`, `universal-access`, `webview-setting` |
| `webview_urlloading_android` | android | observe | PLATFORM-10 | `unvalidated`, `url-handler`, `validated` |
| `background_snapshot_ios` | ios | observe | PLATFORM-14 | `background`, `capture-check`, `cover-added`, `root-hidden`, `screenshot-observer` |
| `backup_eligible_ios` | ios | observe | STORAGE-09 | `backup-eligible`, `backup-sensitive`, `excluded`, `icloud-kvs` |
| `biometric_ios` | ios | observe | AUTH-04, AUTH-05, AUTH-06, CRYPTO-12 | `biometry-any`, `biometry-current-set`, `domain-state-compared`, `event-bound`, `fallback-passcode`, `fallback-title-empty`, `keychain-bound` |
| `crypto_params_ios` | ios | observe | CRYPTO-01, CRYPTO-02, CRYPTO-03, CRYPTO-04 | `broken-alg`, `cipher`, `ecb`, `iv-null`, `iv-reuse`, `iv-seen`, `key-multiuse`, `low-rounds`, `weak-hash` |
| `debugger_detection_ios` | ios | observe | RESILIENCE-18 | `dbg-check`, `dbg-check-exception-ports`, `dbg-check-getppid`, `dbg-check-ptrace`, `dbg-check-ptrace-dlsym`, `dbg-check-sysctl` |
| `deeplink_ios` | ios | observe | PLATFORM-02 | `custom-scheme`, `outgoing`, `parsed`, `universal-link` |
| `enforced_update_ios` | ios | observe | CODE-04 | `lookup`, `store-redirect` |
| `entitlement_apis_ios` | ios | observe | PRIVACY-02 | `entitlement-api`, `entitlement-app-groups`, `entitlement-healthkit`, `entitlement-homekit`, `entitlement-icloud`, `entitlement-keychain-sharing`, `entitlement-network-ext`, `entitlement-nfc`, `entitlement-push`, `entitlement-signin`, `entitlement-siri` |
| `file_protection_ios` | ios | observe | STORAGE-02 | `complete`, `complete-unless-open`, `protection-none`, `until-first-auth` |
| `hook_detection_probe_ios` | ios | probe | RESILIENCE-10, RESILIENCE-19 | `probe-callback` |
| `identifiers_ios` | ios | observe | PRIVACY-04 | `att-status`, `carrier`, `device-name`, `devicecheck`, `idfa`, `idfv`, `install-id`, `shared-id` |
| `jailbreak_detection_ios` | ios | observe | RESILIENCE-02 | `frida-port-check`, `jb-check`, `jb-check-dlopen`, `jb-check-dyld`, `jb-check-file`, `jb-check-fork`, `jb-check-symlink`, `jb-check-sysctl`, `jb-check-url`, `jb-check-write` |
| `keychain_access_ios` | ios | observe | STORAGE-05, STORAGE-01, CRYPTO-12 | `always`, `keychain`, `keychain-bound`, `not-this-device-only`, `secure-enclave`, `synchronizable`, `this-device-only`, `user-presence` |
| `logging_ios` | ios | observe | STORAGE-07, RESILIENCE-13 | `log`, `marker`, `os-log`, `pii-candidate`, `sensitive`, `verbose` |
| `network_apis_ios` | ios | observe | NETWORK-03, AUTH-02 | `auth-header`, `cleartext`, `connect`, `plain-tcp-80`, `url`, `validation-off`, `weak-tls` |
| `pasteboard_ios` | ios | observe | PLATFORM-03 | `expires`, `general`, `local-only`, `named`, `pasteboard`, `sensitive` |
| `pinning_observe_ios` | ios | observe | NETWORK-06 | `manual-pin-compare`, `pin-config`, `pin-fail`, `pin-ok` |
| `protected_resources_ios` | ios | observe | PRIVACY-02 | `protected-resource`, `purpose-key-missing`, `purpose-key-present`, `sdk-caller` |
| `random_ios` | ios | observe | CRYPTO-08 | `insecure-random`, `secure-random` |
| `screen_lock_ios` | ios | observe | CRYPTO-13 | `screen-lock-check` |
| `sdk_data_ios` | ios | observe | PRIVACY-09 | `marker`, `pii-pattern`, `sdk-call` |
| `storage_writes_ios` | ios | observe | STORAGE-01 | `appgroup`, `coredata`, `encrypted-store`, `file-write`, `plaintext`, `plaintext-sensitive`, `realm`, `sqlite`, `userdefaults` |
| `text_fields_ios` | ios | observe | PLATFORM-11 | `cache-eligible`, `card-field`, `secure`, `sensitive-field`, `sensitive-field-cache-eligible`, `sensitive-field-unmasked`, `text-field`, `unmask-toggle` |
| `trust_eval_ios` | ios | observe | NETWORK-04, NETWORK-06 | `accept-all`, `custom-anchor`, `trust-eval` |
| `virtual_device_ios` | ios | observe | RESILIENCE-04 | `vd-check`, `vd-check-attest`, `vd-check-bt`, `vd-check-camera`, `vd-check-env`, `vd-check-file`, `vd-check-gpu`, `vd-check-nfc`, `vd-check-sysctl` |
| `webview_bridge_ios` | ios | observe | PLATFORM-08 | `bridge`, `custom-world`, `page-world`, `user-script` |
| `webview_debug_ios` | ios | observe | RESILIENCE-16 | `debug-enabled`, `unsupported` |
| `webview_file_access_ios` | ios | observe | PLATFORM-09, PLATFORM-10 | `broad-read-access`, `deeplink-derived`, `file-load`, `file-url-relaxed`, `js-on`, `uiwebview`, `universal-relaxed` |


## 18. 운용 주의 사항

- spawn 모드가 필요한 관측: `strictmode_android`(RESILIENCE-13)·`webview_debug_android`(RESILIENCE-16)은 `Application.onCreate` 구간을 보아야 하므로 attach 모드에서는
  경고만 남기고 호출을 놓칠 수 있다. iOS 의 `deeplink_ios`(콜드 스타트 딥링크)·`background_snapshot_ios`·`trust_eval_ios`·`webview_bridge_ios`·`webview_file_access_ios`
  는 `xr.stage === "early"` 일 때 앱 클래스를 동기 검사한다. 해당 항목을 확정하려면 `xraygun hooks restart --mode spawn`(부착 전이면 `hooks attach --mode spawn`, 또는 `hooks.mode: spawn`)으로 한 번 더 세션을 돌린다.
- iOS 사각지대: Swift 전용 API(CryptoKit, Swift 전용 SDK 파사드, Swift `Data ==` 로 수행하는 도메인 상태 비교), 인라인 `svc 0x80` 시스템 콜, 서드파티 TLS 스택,
  포커스된 적 없는 텍스트 필드 값은 ObjC 런타임 훅에 잡히지 않는다. `webview_debug_ios` 는 iOS 16.4 미만에서 `unsupported` 로 끝난다. `trust_eval_ios` 는 부착 뒤 첫
  인증 챌린지를 놓칠 수 있다 (completion 블록을 처음 볼 때 훅).
- 파라미터 덮어쓰기: `hooks.params.<이름>.<키>` (xraygun.yaml) 또는 스펙 `args` 로 머리말 `params` 를 바꾼다. 같은 키는 스펙 `args` 가 우선하며, 내장 체크리스트 스펙은
  `args` 를 지정하지 않으므로 `hooks.params` 가 그대로 적용된다. 내장 스크립트의 대표 키: `clipboard_android.poll_seconds`,
  `pasteboard_ios.poll_seconds`, `text_fields_*`/`accessibility_android`/`storage_writes_ios`/`backup_eligible_ios` 의 `sensitive_hints`, `accessibility_android.dump_delay_ms`,
  `sdk_data_*` 의 `sdk_methods`·`pii_markers`, `trust_eval_android` 의 `proxy_ca_subject`·`empty_issuers_as_accept_all`, 공통 `rate`·`backtrace_frames`.
  각 스크립트의 머리말 `params` 줄이 문서화된 기본값이다.
- 등록 클래스: Android 내장 스크립트는 UI 스레드 작업을 `Java.registerClass` 로 만든 Runnable(`com.xraygun.hooks.WebViewSettingsRunnable`,
  `com.xraygun.hooks.A11yWalkRunnable`)을 `Handler.post` 로 실행한다. 앱이 클래스 목록을 검사하면 이 이름이 보일 수 있다.
- 시뮬레이션(`--demo`)의 구문 검사: `DemoFridaDriver` 는 QuickJS 가 아니라 따옴표를 인식하는 괄호 균형 검사기로 스크립트를 받아들인다. 정규식 리터럴 안에 따옴표·중괄호·
  `//`·`/*` 를 두면 데모에서만 거부될 수 있으므로 내장 스크립트는 `\x22`·`\x7b` 같은 16진 이스케이프를 쓴다. 실기기 경로(`compile_script`)에는 이 제약이 없다.
- 타 스크립트 호환: Frida CodeShare·objection 조각은 머리말 없이 넣어도 되나, 반환값을 바꾸거나 보호 기능을 비활성화하는 조각은 `mode: technique` 로 선언해 판정 보류
  대상(5절)으로 둔다. `send({…})` 원문은 `raw` 태그 증적으로 남고 판정에는 쓰이지 않는다.
- 기기 안전: 핫 패스(`File.$init`, `write`, `SecItemCopyMatching` 등)에는 `xr.ratelimit` 를, UI 스레드가 필요한 작업에는 `Handler.post`/`ObjC.schedule(ObjC.mainQueue, …)` 를 쓴다.
  부착 직후 세션이 종료되면 `startup_terminated` 신호로 모든 `hook.*` 행이 `확인필요` 가 되며 크래시 보고는 `crash_<ts>.txt` 에 남는다. 앱 재기동 루프는 없다
  (spawn 모드는 자동 재기동하지 않음, attach 재부착은 `reconnect_max` 로 제한).
- 멀티 프로세스 앱: 패키지 이름과 같은 주 프로세스만 부착한다 (`보조 프로세스 {n}개 미계측: {names} → target.extra.process 로 선택 가능`). `target.extra.process` 에
  프로세스명(fnmatch) 또는 pid 를 적어 다른 프로세스를 고른다 (iOS 도 동일).
- 체크리스트와 `hooks.builtin: auto`: 내장 스크립트는 체크리스트의 `hook.observe`/`hook.probe` 스펙이 `scripts:`/`script:` 로 참조할 때 자동 선택된다. 참조가 없는
  내장 스크립트를 쓰려면 `hooks.builtin: all` 또는 이름 목록을 적거나 `xraygun hooks load builtin:<이름>` 으로 적용한다.
- 트래픽 귀속 연계: `network_apis_android`·`network_apis_ios` 의 `url`·`connect` 태그 evidence 는 트래픽 서비스의 후킹 접속 조인 근거(`attribution.hook_match`,
  `strong`)로도 쓰인다. 조인 키는 인자의 접속 대상(Android `url`: `[scheme, host[:port]]`, `connect`: `[host|ip, "port=N", …]`; iOS `url` 인자의 URL, `connect`:
  `"host:port"` 또는 `"<호스트> <ip>:<port>"`(호스트를 모르면 `-`))과 기기 시각(`skew_ms` 보정)이며 마스킹된 호스트(`<…>`)는 쓰지 않는다. 사용자 스크립트가 같은 이름·태그·인자 모양을
  따르면 같은 규칙으로 조인되고, 인자 모양을 바꾸면 조인 근거에서 빠짐. `serve`·`start` 는 후킹 서비스 메모리 버퍼를 0.5초마다 읽어 같은 API·인자로 병합된
  반복 관측도 발생 시각마다 조인하고, 버퍼를 연결하지 못한 구성은 증적 jsonl 의 `evidence_count` 줄(100건마다·10초마다)만 보여 반복 요청 일부만 조인.
  후킹 기록의 호스트 이름과 플로우 호스트 이름이 둘 다 있으면 이름이 같아야 하며 서버 IP 비교는 한쪽에 이름이 없을 때만 (iOS `connect` 의
  `"<호스트> <ip>:<port>"` 는 호스트 이름 기준).

## 19. 문제 해결

| 증상 (상태·메시지) | 원인 | 조치 |
|---|---|---|
| `frida 패키지 미설치 → pip install 'xraygun[hooks]' (frida 17.x, 기기 frida-server 와 동일 버전)` (오류) | 호스트에 `frida` 없음 | `pip install 'xraygun[hooks]'` (frida-tools 는 선택, `websockets<14` 고정에 주의) |
| `기기 미검출 ({id}) → adb devices / idevice_id -l 로 연결 확인, hooks.device_timeout 조정` (분리됨, 백오프) | USB 미연결, 시리얼·UDID 오류, adb 서버·usbmuxd 미동작 | `adb devices` / `idevice_id -l` 확인, `target.device` 수정, Windows 는 Apple Mobile Device Support 서비스 확인 |
| `frida-server 연결 실패 → 기기에서 frida-server(root) 실행 상태·버전 확인 (기본 tcp:27042, 원격: hooks.remote 확인)` + `frida-server 실행 후 자동 재접속 (30초 주기, 즉시 재시도: xraygun hooks attach)` (분리됨, 30초 주기 자동 재접속; 설계 결정 B65) | frida-server 미실행 | 기기에서 `su -c /data/local/tmp/frida-server &` (Android) 또는 Frida 패키지 데몬 (iOS). 서버를 띄우면 다음 30초 폴링에서 자동으로 부착되고 재부착 시도 횟수는 소비하지 않는다 (즉시: `xraygun hooks attach`); `xraygun doctor` 의 `frida-server (기기)` 행. `hooks.reconnect: false` 면 폴링 없이 `자동 재접속 비활성 (hooks.reconnect: false) → frida-server 실행 후 xraygun hooks attach 로 수동 재시도` (분리됨 유지) |
| `frida-server 프로토콜 불일치 → 호스트 frida {host} 와 동일 버전의 frida-server 설치 필요` (오류) | 메이저 버전 불일치 | 기기 frida-server 를 호스트 `frida.__version__` 과 같은 릴리스로 교체 |
| `frida-server 버전 차이: 호스트 {host}, 기기 {server} → 동일 버전 권고` (경고, `version_match: false`) | 마이너·패치 버전 차이 | 가능하면 동일 버전으로 맞춘다. `hooks.version_policy: strict` 면 오류로 승격 |
| `비탈옥/비루팅 상태(access=jailed) 또는 frida-server 미응답 → …` (분리됨, 30초 주기 자동 재접속) | 루팅·탈옥 없음 또는 서버 미응답 | 점검 기기 조건 확인 (루팅·탈옥 기기에서 frida-server 를 띄우면 자동 재접속). Gadget 재패키징은 범위 밖 |
| `대상 플랫폼 불일치: 기기 OS {os} ≠ target.platform {platform}` (오류) | 설정 오류 | `target.platform`·`target.device` 수정 |
| `대상 앱 미실행 ({package}) → 기기에서 앱 실행 후 자동 부착 (3초 주기 재확인)` (앱 대기) | 앱이 아직 실행되지 않음 | 정상 상태. 앱을 실행하면 3초 안에 부착 (`hooks.wait_for_app: false` 면 `attach_timeout` 뒤 백오프) |
| `대상 앱 미실행 ({package}) → 앱 실행 후 자동 부착 대기 (hooks.wait_for_app: false, 백오프 주기 재확인, 최대 60초)` (분리됨, 백오프) | `hooks.wait_for_app: false` 에서 앱 미실행 | 정상 상태. `앱 대기` 로 들어가지 않고 5·10·20·40·60초 백오프로 재확인하며 시도 횟수를 소비하지 않음 (설계 결정 B72) |
| `지정 프로세스 미실행 ({process}) → 기능 수행으로 프로세스 기동 후 자동 부착 (3초 주기 재확인), 주 프로세스 부착은 target.extra.process 제거` (앱 대기) | `target.extra.process` 의 프로세스명(보조 프로세스 등)이 아직 없음 | 그 프로세스를 띄우는 기능을 수행하거나 선택자를 제거. 숫자만인 값은 pid 로 해석 |
| `재부착 비활성 (hooks.reconnect_max: 0) → 수동 재시작 필요 (xraygun hooks attach)` (오류) | 부착 뒤 세션이 끊겼고 `hooks.reconnect_max: 0` | `xraygun hooks attach` 로 수동 재부착. 첫 연결(기기 미검출·frida-server 대기)은 시도 횟수를 세지 않으므로 0 으로도 첫 부착은 이루어진다 (B72) |
| `target.extra.process ({process}) 는 attach 모드 선택자 → spawn 모드는 패키지 {package} 기동` (로그) | spawn 모드에서 프로세스명 선택자 지정 | 정보. spawn 은 항상 `target.package` 를 기동하며 선택자는 attach 재부착에만 쓰인다 |
| `프로세스명 중복 일치 ({names}) → target.extra.process 를 정확한 이름 또는 pid 로 지정` (오류) | fnmatch 가 여러 프로세스에 일치 | `target.extra.process` 를 정확히 지정 |
| `앱 기동 대기 시간 초과 ({attach_timeout}초, 기기 측 20초 제한) → 패키지명·기기 상태 확인` (분리됨) | spawn 실패 (RoboLauncher 20초) | 패키지명 확인, attach 모드로 전환, 기기 재부팅 |
| `이전 앱 기동 요청 처리 중 → 기동 완료 후 부착` (분리됨) | 앞선 spawn 요청이 기기에서 끝나기 전에(시간 초과·분리 뒤 포함) 다시 기동을 요청함 | 조치 불필요. 앞선 기동이 끝나면 앱을 재개하고 attach 모드로 자동 부착. `hooks.reconnect: false` 면 20초 뒤 `xraygun hooks restart --mode spawn` |
| `앱 재개 시간 초과 ({attach_timeout}초) → 기기·frida-server 상태 확인` (분리됨) | spawn 모드에서 스크립트 적용 뒤, 또는 재연결 뒤 재개 요청에 응답 없음 | 재개를 다시 요청하고 attach 모드로 자동 재부착. 초기화 구간이 필요하면 `xraygun hooks restart --mode spawn` |
| `기동 후 …, 재개 불가 (연결 끊김) → 재연결 시 재개, …`, `기동 후 …, 재개 응답 없음 (4초) → …`, `앱 기동 응답 유실 (연결 끊김) → 재연결 시 재개, …` (로그) | 앱을 일시 정지 상태로 기동하는 중 USB·frida-server 단절·지연 | 연결이 돌아오면 자동 재개 (`재연결 → 일시 정지 프로세스 재개 (pid {pid})`). 도구를 종료했거나 재연결되지 않으면 기기에서 앱 강제 종료 후 재실행 |
| `기동 후 …, 재개 불가 → 일시 정지 프로세스 종료 (pid {pid})`, `재연결, 재개 불가 → 일시 정지 프로세스 종료 (pid {pid})` (로그) | 기기가 재개를 거절함 (권한·SELinux 등) | 앱은 종료됨. 함께 표시된 진단을 해결한 뒤 앱을 다시 실행하거나 `xraygun hooks restart --mode spawn` |
| `후킹 서비스 종료 중 → 서버 재시작 후 재요청` (409) | 서버가 종료 신호를 받은 뒤의 부착·적용 요청, 또는 그때 처리 중이던 요청 | `xraygun serve` 로 서버를 다시 시작한 뒤 재요청 |
| `후킹 세션 종료 응답 없음 → 분리 확인 없이 종료` (로그) | 도구를 종료할 때 기기가 세션 분리에 응답하지 않음 | 조치 불필요 (관측 기록은 저장됨). 다음 부착이 실패하면 frida-server 재시작 |
| `…, 재개·종료 불가 → 앱이 멈춰 있으면 …`, `앱 기동·재개 응답 없음 (5초) → …`, `종료 전 앱 재개 미확인 → …` (오류 로그) | 기기가 재개를 거절하고 종료 요청도 실패, 도구 종료 뒤 5초 안에 앱 기동이 끝나지 않음, 연결이 끊긴 채 도구를 종료함 | 기기에서 앱 강제 종료 후 재실행 |
| `앱 기동 실패 ({package}) → 패키지 설치 여부 확인` (오류) | 패키지 미설치 | 설치 확인 (`xraygun pull --list`) |
| `계측 권한 거부 → frida-server root 실행·SELinux(--policy-softener) 확인` (오류) | 권한·SELinux | frida-server 를 root 로, 필요 시 `--policy-softener` 옵션 |
| `frida 연결 끊김 (reason=…) → USB 연결·frida-server 상태 확인 후 자동 재접속 {n}/{max}` (분리됨) | USB·서버 단절 | 자동 재부착 대기. `재부착 {max}회 실패 → 수동 재시작 필요 (xraygun hooks attach)` 면 수동 부착 |
| `대상 프로세스 종료 (reason={reason}) → 런타임 보호(RASP) 또는 크래시 가능성, 증적 저장 완료 ({file})` | 앱 종료 | `crash_<ts>.txt` 검토. 부착 직후면 RESILIENCE-10/19 관점에서 평가, 우회 스크립트(technique)는 점검자 판단으로 |
| `훅 스크립트 구문 오류 {file}:{line} → {message}` (스크립트 오류) | QuickJS 구문 오류 | `xraygun hooks lint` 로 줄 번호 확인 후 수정 |
| `스크립트 로드 시간 초과 ({timeout}초): {name} → 초기화 코드의 동기 대기(enumerateLoadedClasses, recv().wait) 확인` | 초기화에서 블로킹 | 동기 열거·대기 제거, 머리말 `timeout` 또는 `hooks.script_timeout` 조정 |
| `ReferenceError: 'Java' is not defined` | 브리지 미로드 | `bridges: none` 이면 자동으로 `lazy` 재적용. 아니면 `hooks.bridges`·머리말 `bridges` 확인 |
| `로드된 스크립트 없음 → xraygun hooks lint 로 구문 확인` (부착됨, 진단) | 모든 스크립트 적용 실패 | lint 결과 수정, `hooks.disabled`·플랫폼 접미사 확인 |
| `관측 스크립트 해제·재적용은 세션 재시작으로 수행 → xraygun hooks restart` (409) | 공유 훅 대상 규칙 (5절) | `xraygun hooks restart` 후 원하는 구성으로 재적용 |
| `후킹 세션 미부착(…) → 부착 후 재평가` (항목 미점검) | 세션 없음 | 부착 대기 또는 `xraygun hooks attach`; 대시보드 `부착` |
| `관찰 {s}초, 앱 이벤트 {n}건 → 세션 지속 후 재평가` (확인필요) | 세션이 짧거나 앱 이벤트 없음 | 앱 기능(로그인·결제 등) 수행 후 `min_session_seconds` 경과를 기다린다 |
| `우회 스크립트 {names} 적용 중 → 판정 보류, 해제 후 재평가` | technique 스크립트 적용 중 | `xraygun hooks unload NAME` 뒤 재평가 |
| `기기·호스트 시각 차이 {s}초 → 귀속 창 보정 적용` (경고) | 기기 시계 오차 | 보정은 자동. 큰 차이면 기기 시각 동기화 |
| `스크립트 변경 감지: {name} → xraygun hooks load {name} 또는 xraygun hooks restart 로 적용` | 파일 수정 | 재적용 또는 재시작 (자동 재적용 없음) |
| `구문 검사 생략 (frida.attach(0) 불가: {reason}) → 정규식 검사만 수행` | Windows 등 시스템 세션 불가 | lint 는 정규식 검사만 수행. 실제 구문 오류는 적용 시 `훅 스크립트 구문 오류` 로 드러난다 |
| `원격 frida-server 주소 사용 중 → hooks.remote 확인` / `지원하지 않는 세션 옵션 → hooks 설정 키 확인` | 설정 오류 | `hooks.remote`·`hooks.runtime` 등 확인 |

## 20. 실기기 수용 점검 절차

이 저장소의 자동 테스트는 기기 없이(가짜 드라이버·시뮬레이션) 실행되므로 다음 절차를 점검자의 기기에서 1회 수행해 실기기 경로를 확인한다. 결과가 다르면 그 출력을
시뮬레이션 백엔드와 테스트 픽스처에 추가해 회귀 테스트로 고정한다 (README 14절).

1. 루팅 Android 기기에 호스트 `frida` 와 같은 버전의 frida-server(`frida-server-<버전>-android-<abi>.xz`)를 `/data/local/tmp` 에 push 하고 `su` 로 실행.
   `xraygun doctor -p xraygun.yaml` 의 `frida` · `브리지 번들` · `frida-server (기기)` · `후킹 스크립트` 행이 모두 정상.
2. 앱을 실행하기 전에 `xraygun serve -p xraygun.yaml` 을 시작해 상태가 `앱 대기` 인지 확인하고, 앱을 실행하면 3초 안에 `부착됨` 으로 바뀌는지 확인 (attach 순서 독립성).
3. 알려진 앱에 부착해 `crypto_params_android` 이벤트가 대시보드 후킹 패널·`xraygun hooks events --follow` 에 보이는지 확인.
4. `xraygun serve` 를 재시작해 복원 세션 줄(`복원 세션 {old} 포함`)과 함께 이전 판정이 유지되는지 확인.
5. 같은 Java 메서드(`Cipher.getInstance`)를 후킹하는 스크립트 두 개를 적용한 뒤 먼저 적용한 것을 해제해도 두 번째 훅이 계속 동작하는지 확인
   (동작하면 공유 훅 대상 규칙의 완화 여부를 결정).
6. `xraygun proxy set --usb 8080` → `xraygun ca check` → `xraygun ca push` 후 설정 앱에서 `Download/mitmproxy-ca.cer` 로 사용자 저장소 설치 → `ca check` 로 `user` 확인.
7. `ca_trust` 단계(none → user → system)마다 캡처 세션을 하나씩 돌려 NETWORK-04/05/06 이 마지막 단계 뒤에도 각자의 판정을 유지하는지 확인.
8. `xraygun proxy status` 의 `기기·호스트 시각 차이` 값(`adb shell date +%s`)과 후킹 상태의 `skew_ms` 가 합리적인지 확인.
9. HAR 파일 하나를 `xraygun flows import` 로 가져와 호스트 인벤토리와 항목 판정에 반영되는지 확인.
10. iOS 탈옥 기기: `build.frida.re` 의 Frida 패키지 설치 후 1–4 를 반복하고, `xraygun proxy guide --ios` 절차로 프록시·CA 를 설정한 뒤
    `xraygun flows session start --ca-trust system` 으로 기록.
