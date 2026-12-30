# x-raygun 후킹 스크립트 작성 안내

프로젝트 디렉터리의 `hooks/` 에 Frida 스크립트(`*.js`)를 저장하면 x-raygun 이 부착 시점에 자동으로 적용하고, 머리말의 `items` 에 적힌
체크리스트 항목에 `hook.observe` 점검 행을 자동으로 연결해 스크립트가 보낸 관측·판정 메시지로 항목을 판정한다. 본 문서는 그 스크립트를
작성·검증·운용하는 절차와 규약(머리말 문법, `xr.*` 프리루드 API, 메시지 규약 `xraygun.hook/1`, 값 가리기, Frida 17 호환 규칙, 브리지,
템플릿, 자동 연결, 세션 복원, 내장 스크립트 카탈로그, 문제 해결, 실기기 수용 점검, 앱 파일·메모리 덤프)을 다룬다. 설치·설정·명령 전반은 [가이드](guide/ko/README.md),
엔진·서비스 사양은 docs/SPEC.md 13절 참조.

> 점검 권한이 있는 앱과 시험용 기기에만 사용한다. 후킹은 앱 프로세스에 코드를 넣고, 증적에는 함수에 전달된 비밀번호와 토큰이 원문으로 남는다.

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
21. [앱 파일·메모리 덤프 (xraygun dump)](#21-앱-파일메모리-덤프-xraygun-dump)

## 1. 개요와 동작 원칙

| 구분 | 내용 |
|---|---|
| 전제 | `xraygun.yaml` 의 `hooks.enabled: true`, 루팅 Android 10 이상 또는 탈옥 iOS 15 이상 점검 기기, 호스트 `frida` 패키지(x-raygun 폴더에서 `pip install -e '.[hooks]'`, 17.x)와 동일 버전의 `frida-server`(root) 실행 (`xraygun doctor -p xraygun.yaml` 의 `frida` · `브리지 번들` · `frida-server (기기)` 행으로 확인) |
| 자동 적용 | `hooks/` 아래 `*.js` 가운데 머리말 `autorun: true`(observe/custom 기본값) 스크립트는 부착(attach) 또는 기동(spawn) 시점에 자동으로 적용된다. 설정 키 없이 파일을 두는 것만으로 다음 부착부터 동작 |
| 자동 연결 | 머리말 `// @xraygun items: STORAGE-01` 의 항목에 엔진 시작 시 연결(`hooks.autobind`, 기본 true): 항목에 `hook.observe` 스펙이 있으면 그 스펙의 `scripts` 에 추가(기존 태그 규칙·`absent_status`·주기 유지), 없으면 새 `hook.observe` 스펙(`absent_status: review`, 30초 주기) 추가 (15절). 대시보드·TUI·보고서에 일반 점검 행으로 표시되고 행 판정은 스크립트 `verdict`/`finding` 상태와 태그 분류 결과를 합친 최악값이다 (더 나은 `verdict` 는 증적 줄로만 남음, 15절·설계 결정 B66) |
| 관측과 우회 구분 | 자동 적용되는 observe 스크립트는 MASTG 동적 테스트가 요구하는 API 호출과 인자를 기록할 뿐 반환값·동작을 바꾸지 않는다. 앱 동작을 바꾸는 우회(technique) 스크립트는 내장 디렉터리와 프로젝트 `hooks/` 어디에나 둘 수 있고, 수동으로만 적용되며 적용 중에는 관련 항목 판정을 보류한다 (5절) |
| 값 표시와 마스킹 | `traffic.mask_mode` 를 따른다. 기본값 `off` 는 관측한 값을 원문 그대로 증적·상태 파일·WS·UI 에 남긴다. `full`(과 `partial`)은 스크립트 안의 `xr.str`/`xr.maskLike` 1차 마스킹과 호스트의 2차 마스킹(`protocol.mask_text`)을 모두 거친 값만 남긴다. 태그와 판정은 어느 쪽이나 같다 (8절) |
| 증적 | `evidence_dir/hooks/<세션 id>/` 에 스크립트별 `<이름>.jsonl`·`<이름>.log`·파일 증적·`session.json`·크래시 보고가 남고 대시보드 `/evidence/` 경로로 열람한다 (16절) |
| 호환 | 머리말 없는 파일(Frida CodeShare·objection 조각)도 `mode=custom, bridges=auto` 로 받아들이며, 규약을 모르는 `send()` 페이로드는 `raw` 태그의 증적으로 남는다. Frida 16 전용 API 는 lint 가 이전 방법을 안내한다 (9절) |

## 2. 빠른 시작

```bash
xraygun init                                  # xraygun.yaml + hooks/README.md + hooks/example_observe.js.disabled 생성
# xraygun.yaml: hooks.enabled: true, target.package/device 기재 (traffic.pii_markers 를 두면 입력 마커 태그·마스킹에 쓰임)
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
내장 스크립트 59개는 검사 대상 아님 → 포함 검사: xraygun hooks lint --builtin
```

서버 실행 중의 동작은 명령줄이나 화면에서 확인한다.

- 명령줄: `xraygun hooks status`(세션 상태·스크립트 표), `xraygun hooks events --follow`(이벤트 스트림).
- 대시보드 `후킹` 탭: 왼쪽에 용도별로 묶은 스크립트와 켜고 끄는 스위치, 가운데에 연결 상태와 호출 목록, 오른쪽에 고른 호출의 넘긴 값·돌려준 값·부른 위치·점검 항목.
  `연결`, `앱을 새로 켜서 연결`(spawn), `탐지 시험`(프로브), `연결 끊기`, `앱 다시 시작` 버튼은 할 수 있는 상태일 때만 나온다. 목록은 호출·판정·로그·파일·진행으로 나누어 보고,
  `멈춤` 을 누르면 새 호출이 와도 목록이 움직이지 않는다. 세션 번호와 Frida 버전, 앱 종료 이력은 `연결 정보` 에 있다.
- TUI `후킹` 탭(`4` 키): `a` 부착·분리·다시 시작·후킹 탐지 시험, `Space` 스크립트 켜기와 끄기(호출 목록에서는 멈춤과 이어 보기), `f` 목록 종류, `v` 스크립트 정보와 원문, `i` 점검 항목 열기,
  `p` 증적 지정. `L` 은 어느 탭에서나 로그·후킹·트래픽을 받은 차례대로 보는 `실행 기록` 창을 연다.

스크립트 이름은 화면에 한국어로 표시되고 파일 이름은 스크립트 정보에 있다. `취약점` 탭에서 항목을 열면 그 항목에 연결된 스크립트의 최근 이벤트가 `이 항목의 후킹 기록`(TUI 는 `후킹 관찰`)에 나온다.
보고서에는 `## 후킹 관찰` 절과 취약·확인필요·오류 항목의 증적 원문이 실린다. 증적은 항목마다 120줄까지 싣고 나머지는 `(외 N줄, JSON 보고서 참조)` 로 적으므로 전체는 `xraygun report --format json` 으로 받는다.

## 3. 스크립트 위치·탐색·참조

- 탐색 범위: `hooks.scripts_dir`(기본 `hooks`, 프로젝트 파일 기준 상대 경로) 바로 아래의 `*.js` 와 한 단계 아래 디렉터리(`hooks/custom/*.js`)의
  파일. 이름이 `_` 또는 `.` 으로 시작하는 파일과 확장자 `.disabled` 파일은 목록에 `비활성` 으로 표시되고 적용되지 않는다. 2 MiB 를 넘는 파일은
  거부(`스크립트 크기 초과(2 MiB) → 번들 분할`), UTF-8 BOM 은 제거한다.
- 이름 충돌: 프로젝트 스크립트의 `name` 이 내장 스크립트와 같으면 프로젝트 파일이 내장을 대체한다 (`내장 스크립트 대체: {name} → {path}`).
  `hooks.disabled` 에 적힌 이름은 내장·프로젝트를 가리지 않고 적용하지 않는다.
- 참조 형식 (체크리스트 `scripts:` 인자, `xraygun hooks load NAME`, `xraygun hooks run --script REF`): `builtin:<이름>`(내장 강제), `<이름>`(프로젝트 우선 → 내장; 플랫폼
  접미사 생략 가능: Android 대상에서 `crypto_params` 는 `crypto_params_android`), `custom/<파일>.js` 또는 구분자가 있는 경로(프로젝트 디렉터리
  기준). 없는 참조는 `후킹 스크립트 없음: {ref} → xraygun hooks list 로 확인`.
- 내장 선택 (`hooks.builtin`): `auto`(기본, 체크리스트의 `hook.*` 스펙이 참조하는 내장 스크립트와 수동 적용용 technique 스크립트) · `all` · `none` · `[이름 목록]`. `xraygun hooks load`·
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
| `tests` | `MASTG-TEST-\d{4}` 쉼표 목록 | 비어 있음 | 참고용 (UI·보고서 표기) |
| `autorun` | `true` \| `false` | observe/custom `true`, probe/technique `false` | 부착·기동 시 자동 적용 여부 |
| `run_last` | `true` \| `false` | probe `true` | 관측 스크립트와 프로브 게이트 이후에 적용 |
| `priority` | 정수 0–99 | 50 | 적용 순서 (낮은 값 먼저) |
| `bridges` | `java`, `objc`, `swift` 쉼표 목록 \| `auto` \| `none` | `auto` (android → java, ios → objc, swift) | 제공·선행 삽입할 브리지 (10절). iOS 대상에 `java` 는 lint 오류 (`bridges=java 는 Android 전용`) |
| `params` | 한 줄 JSON 객체 또는 `k=v;k2=v2` | `{}` | 문서화된 기본값. 병합 순서 머리말 `params` < `hooks.params[이름]` < 스펙 `args` |
| `frida` | `>=17` 또는 `>=17.26` | `>=17` | 호스트 frida 최소 버전. 미충족 시 `Frida 버전 요구 미충족 ({req}) → 스크립트 건너뜀` |
| `description` | 한 줄 (200자 이내, 표현 규칙 준수) | 비어 있음 | `hooks list`·대시보드·보고서 |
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
| `observe` | 내장 관측 스크립트. API 호출·인자·태그만 기록 | true | `evidence`, `log`, `file`, `progress` (`finding`/`verdict` 는 lint 오류) | 부착·기동 시 `priority` → 이름 순 |
| `custom` | 점검자 스크립트 (프로젝트 기본값). 관측과 함께 항목 판정 메시지 송신 가능 | true | 전부 (`verdict` 는 머리말 `items` 의 항목에만) | 관측 스크립트와 같은 순서 |
| `probe` | 후킹 탐지 프로브 (RESILIENCE-10). 민감 API 를 후킹해 길이·해시 기록(`mask_mode: off` 는 원문 포함), API 별 `finding{fail}` 1회 | false | 전부 | `hook.probe` 의 `auto_load`, `xraygun hooks probe`, 대시보드 후킹 탭의 `탐지 시험`, TUI 의 `후킹 탐지 시험` 으로만. 관측 스크립트가 전부 적용되고 부착 후 `delay_seconds` 가 지난 뒤(프로브 게이트) |
| `technique` | 앱 동작을 바꾸는 우회 스크립트 (피닝·루팅 탐지 우회 등, 내장·프로젝트 모두 가능) | false | `log` 중심 | `xraygun hooks load NAME`, REST `POST /api/hooks/scripts/{name}/load`, 후킹 탭의 스크립트 스위치(TUI 는 `Space`)로만. 항상 마지막에 적용 |

- 적용 순서: (1) 내장 observe 와 프로젝트 observe/custom 스크립트를 `priority`(0–99, 기본 50) → 이름 순으로 순차 적용, (2) probe, (3) technique,
  (4) 머리말 `run_last: true` 스크립트는 관측 스크립트 적용 완료·프로브 게이트(`probe_gate()`) 뒤에 별도 로더가 순차 적용한다(게이트는 run_last 스크립트를 세지 않음).
  순차 적용은 어떤 스크립트의 실패가 다른 스크립트의 오류를 가리지 않게 하기 위한 것이며, `hooks.load_budget`(기본 120초)이 지나면 상태는
  `부착됨` 이 되고 남은 스크립트는 백그라운드에서 계속 적용된다 (`적용 지연 스크립트 {n}개 → 백그라운드 계속`).
- spawn 모드(`hooks.mode: spawn` 또는 `hooks attach --mode spawn`): 앱을 재기동해 일시 정지한 상태에서 autorun 스크립트를 `stage=early` 로 적용한 뒤
  재개한다 (`resume_grace`, 기본 7초 안에 적용이 끝나지 않아도 재개. Android 는 시작 뒤 10초 안에 재개하지 않은 앱을 강제 종료한다). `Application.onCreate` 구간(StrictMode, `setWebContentsDebuggingEnabled`)과
  앱 델리게이트 초기화(iOS 딥링크 처리기·백그라운드 스냅샷·신뢰 평가 처리기 검사)는 이 모드에서만 관측된다. attach 모드로 부착하면 해당 내장 스크립트가
  `attach 모드 → … spawn 모드 권고` 경고를 남기고, `strictmode_android`·`webview_debug_android` 는 부분 관측으로 보고해 미관측이 `확인필요` 로 남는다(15절). spawn 모드에서 앱이 종료되면 자동으로 재기동하지 않고 같은 패키지의 attach 대기(`앱 대기`)로 전환한다.
- 기동한 앱의 재개 보장: 재개 전에 도구를 종료하거나(Ctrl-C, SIGTERM) 세션이 끊기거나 오류가 나면 앱을 바로 재개한다
  (`기동 후 … → 일시 정지 프로세스 재개 (pid {pid})`). 기기가 재개를 거절할 때만 앱을 종료한다. 연결이 끊겨 재개를 확인하지 못한 앱은 연결이 돌아오면 재개한다: 5초마다
  확인하며(재접속하지 않는 `hooks detach` 뒤·오류·`hooks.reconnect: false` 포함), 재접속할 때는 부착하기 전에 재개한다. 재개되기 전에는 `부착됨` 으로 표시하지 않는다.
  그사이 다른 기기를 연결해도 기억하고 있다가 앱을 기동한 기기가 돌아오면 재개한다(USB 대신 무선 adb 로 다시 연결해 기기 id 가 바뀐 경우 포함).
  이렇게 재개한 앱의 초기화 구간은 관측되지 않았으므로 필요하면 `xraygun hooks restart --mode spawn` 으로 다시 기동한다.
- 재개가 보장되지 않는 경우: 도구를 강제로 끝냄(`kill -9`, 정리 중 Ctrl-C 재입력, 터미널 창 닫기), 연결이 끊긴 채 도구를 종료하고 몇 초 안에 돌아오지 않음, 종료 요청 뒤 5초 안에
  앱 기동이 끝나지 않음, 기기 id 가 바뀌어 돌아왔을 때 다른 USB 기기도 연결되어 있음(한 대만 남기면 재개). 앱이 멈춰 있으면 기기에서 강제 종료 후 재실행.
- 공유 훅 대상 규칙: 여러 스크립트가 같은 Java 메서드를 후킹할 수 있으므로(예: `Cipher.getInstance` 를 storage_writes·crypto_params·프로브가 함께 후킹)
  관측(observe) 스크립트의 해제·재적용은 가장 마지막에 적용된 것만 허용한다. 그 외에는 `409 관측 스크립트는 마지막에 적용한 것만 해제할 수 있음 → 다시 적용은 xraygun hooks restart, 빼려면 hooks.disabled 에 적고 서버 재시작`.
  probe/technique/custom 스크립트는 항상 해제·재적용 가능하다. Android 에서 그 뒤에 적용한 Java 훅 스크립트가 있으면 역순으로 내렸다가 원래 순서로 다시 적용하고
  `공유 훅 유지: {name} 뒤에 적용한 스크립트 {n}개 재적용 (관측 버퍼 유지)` 을 남긴다(프로브는 내리기만 한다). 먼저 적용한 것만 내리면 같은 메서드를 후킹한 뒤 스크립트의
  훅이 끊기고 이후 해제에서 앱이 종료되기 때문이다(Android 15 실기기 확인, 20절 5단계). 분리·재시작·도구 종료 때도 훅은 실제로 걸린 순서의 역순으로 되돌리고 스크립트는 적용의 역순으로 내린다.
  두 순서는 spawn 에서 다르다. Java 훅은 앱을 재개한 뒤에 걸리고 처음 적용한 스크립트의 훅이 마지막에 걸리므로, 스크립트 하나를 내려도 나머지를 모두 내렸다가 다시 적용할 수 있다.
  Android 에서는 내리기 전에 Java 훅을 모두 되돌리고, 훅 안에 있던 앱 스레드가 나올 때까지(2초까지) 기다린 뒤 0.3초를 더 둔다(응답이 없으면 3초까지). 앱 스레드가 훅 안에 있을 때 바로 내리면
  해제된 대체 메서드로 복귀해 앱이 종료되기 때문이다(Android 15 실기기 확인). 그래도 남은 스레드가 있으면 `실행 중인 훅 {n}개 ({names}) → 해제하면 앱이 종료될 수 있음, 종료 시 앱 재실행` 을 남긴다. 브리지를 직접 묶은 ESM 번들은 이 요청을 받지 못하므로 앱이 쉬는 상태에서 내린다.
  해제는 단독으로 진행한다. 진행 중인 적용이 끝난 뒤 시작하고, 해제하는 동안 들어온 적용 요청은 해제가 끝난 뒤 처리한다. 적용끼리는 겹칠 수 있다.
  적용에 실패해 `오류` 가 된 스크립트도 기기에 남은 훅이 있을 수 있으므로 `hooks unload` 로 내리거나 `hooks load` 로 다시 적용할 수 있다.
  도구를 강제로 끝내거나 연결이 끊기면 역순 해제를 할 수 없어 앱이 종료될 수 있다 → 앱 재실행. `xraygun hooks unload NAME` 으로 내린 스크립트는 명시적 `hooks load`·`hooks restart`
  전까지 재부착·자동 적용(`ensure_loaded` 결과 `unloaded`)에서 제외되고 해당 행에는 `[{name}] 수동 해제됨 (xraygun hooks load {name})` 줄이 남는다.
- technique 스크립트와 판정: 적용되면 이름이 `status.bypass_active` 에 들어가고, (a) `hook.observe` 스펙의 `suspend_on` 목록(정확한 이름 또는 fnmatch 글롭,
  예: `bypass_root_*`)과 일치하거나 (b) 그 스크립트의 머리말 `items` 가 항목을 지목하면 해당 행은 `확인필요`(`우회 스크립트 {names} 적용 중 → 판정 보류, 해제 후 재평가`)
  로 보류된다. `flow.pinning` 은 이름이 `bypass_pinning_*`, `*unpinning*`, `*pinning*`, `*ssl*` 과 일치하거나 머리말 `items` 가 NETWORK-04/05/06 을 지목하는
  technique 스크립트가 적용된 동안 보류되고, 그 구간에 수집된 복호화 플로우는 피닝 부재 근거에서 제외된다. 적용 구간은 보고서 `## 후킹 관찰` 의
  `우회 스크립트 적용 구간` 줄과 캡처 세션의 `우회 스크립트` 열에 남는다. 머리말 `timeout` 이 지나면 자동 해제된다(다시 적용하면 그때부터 새로 잰다). 재부착 시 probe/technique 는 자동으로
  다시 적용하지 않는다 (`프로브·우회 스크립트는 재부착 시 자동 적용하지 않음 → 필요 시 수동 적용`).
- 프로브 안내: `xraygun hooks probe` 는 `프로브 스크립트는 런타임 보호가 있는 앱을 종료시킬 수 있음 → 관측 완료 후 실행 (계속: y)` 확인을 거친다 (`--yes` 로 생략).
  콜백 데이터가 오면 RESILIENCE-10 은 `취약`, 콜백도 종료도 없으면 `확인필요` 다. 프로브 적용 직후 앱이 종료되면 1회는 보조 근거이고, 같은 세션에서 크래시 없이 2회 이상
  재현되어야 `양호`(방어 대응 관측)의 근거가 된다. 재부착 때 프로브는 자동으로 다시 적용되지 않으므로 앱을 다시 실행해 부착된 뒤 `xraygun hooks probe` 를 한 번 더 실행한다.
  크래시 종료, 프로브 없이도 비슷한 시간에 끝나는 종료는 `확인필요` 다 (15절 `hook.probe` 판정).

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
| `xr.mask` | `"off"` \| `"full"` | 값 표시 방식 (`traffic.mask_mode`, `partial` 은 `"full"` 로 전달). 값을 스스로 줄이거나 가리는 스크립트는 `off` 에서 원문을 보낸다 (8절) |
| `xr.send(kind, body, data)` | `kind` 문자열, `body` 객체, `data` ArrayBuffer(선택) | 공통 필드(`schema, kind, script, seq, ts, tid, dropped`)를 채워 `send()`. 보통 아래 전용 함수를 쓴다 |
| `xr.evidence(api, args, extra)` | `api` ≤ 160자, `args` 배열(각 원소 `xr.str` 적용), `extra` = `{ret, tags, test, items, backtrace, extra, module}` | 관측 1건. `items` 를 주면 그 항목 행에만 집계 (7절 라우팅) |
| `xr.finding(status, summary, extra)` | `status` ∈ `pass\|review\|fail`, `summary` ≤ 300자, `extra` = `{items, test, api, args, tags, backtrace, extra}` | 판정 메시지 (probe/custom/technique 만). 요약은 `<관찰 사실> → <영향/판단>` |
| `xr.verdict(item, status, summary, extra)` | `item` 항목 ID, `extra` = `{test, evidence: [문자열 ≤ 40개], extra}` | 항목 판정 메시지 (custom 만, 머리말 `items` 의 항목만). 같은 (스크립트, 항목)의 최신 값이 유지 |
| `xr.log(level, msg)` | `level` ∈ `debug\|info\|warn\|warning\|error`, `msg` 는 `xr.str` 적용(256자 절단) | 스크립트 로그 (`<이름>.log`; info 이상은 엔진 로그 `hook` 분류, 초당 20건 제한) |
| `xr.file(name, mime, buf, extra)` | `name` `^[A-Za-z0-9._-]{1,80}$`, `mime` ≤ 80자, `buf` ArrayBuffer, `extra` = `{items, test, note}` | 파일 증적 (`hooks/<세션>/<스크립트>/<seq:06d>_<name>`, `hooks.max_file_bytes` 이하). 텍스트는 `xr.send("file", {name, mime, size, extra: {text}})` 로도 가능 (`extra` 상한 4 KiB 를 넘는 텍스트는 프리루드가 바이너리 데이터로 바꿔 보냄) |
| `xr.progress(phase, extra)` | `phase` ∈ `init\|hooked\|idle\|error\|unsupported`, `extra` = `{hooked, failed, partial, detail, done, total}` | 설정 진행 상황. 훅을 모두 건 뒤 `hooked` 를 1회 보낸다: 이 보고가 연속 관측의 시작점이며, 보내지 않으면 미관측이 근거가 되지 않는다. `partial: true` 는 일부 경로를 보지 못한다는 뜻이고 `detail` 에 그 범위를 적는다(아래 관측 범위 함수가 자동으로 붙이기도 한다). `unsupported` 의 `detail` 은 항목 증적에 `[{script}] {detail}` 로 표시. `unsupported`·`error`·`partial` 이거나 `hooked` 의 `hooked` 가 0 이면 이벤트가 없어도 `확인필요` |
| `xr.str(v)` | 임의 값 → 문자열 | null → `"null"`, ArrayBuffer → `<bytes:N>`, 인터페이스 타입 Java 객체는 `xr.javaText`, 그 밖의 객체는 `toString`/`JSON.stringify`, 256자 절단 후 `xr.maskLike` |
| `xr.javaText(v)` | 임의 값 → 문자열 또는 null | 인터페이스 타입(`java.util.Set`·`Map`·`List`)으로 받은 Java 객체의 `toString()` 결과. 이런 래퍼에는 `toString` 이 없어 `String(v)` 가 `[object Object]` 가 된다. 그런 객체가 아니거나 Java 브리지가 로드되지 않았거나 읽지 못하면 null (브리지를 새로 로드하지 않음). 절단·마스킹은 하지 않는다 |
| `xr.maskLike(s)` | 문자열 → 문자열 | 표시용. `xr.mask` 가 `off` 면 원문 그대로, 아니면 `xr.redact` 와 같음 |
| `xr.redact(s)` | 문자열 → 문자열 | 표시 방식과 무관하게 Bearer 토큰·JWT·16자리 카드번호·주민등록번호·휴대전화·이메일 형태를 `<masked:N>` 으로 (길이 보존). 중복 제거 키처럼 모드에 따라 달라지면 안 되는 값에 사용 |
| `xr.looksSensitive(s)` | 문자열 → bool | `xr.redact` 의 패턴에 맞는 값이 있으면 true. 마스킹 사용 시 가릴 글을 고르는 데 쓰며, 취약 태그는 `xr.value` 로 판단 (`off` 에서 `xr.maskLike` 는 원문을 돌려주므로 결과를 원문과 비교해 판단하지 않는다) |
| `xr.trunc(s, n)` | 문자열, 길이(기본 256) | 절단 (끝에 `…`) |
| `xr.argList(prefix, items, sep)` | 접두 문자열, 항목 문자열 배열, 구분자(기본 `,`) → 인자 배열 | `이름=값` 목록을 `xr.evidence` 인자로. `off` 는 256자 절단에 뒤 항목이 사라지지 않도록 항목 경계에서 여러 인자로 나눔(24개까지, 인자마다 접두 반복), `full` 은 한 인자. 24개를 넘으면 23개와 빠진 항목 수 `외 N개` 를 반환하며, 부른 쪽이 목록 끝에 적은 `외 N개` 도 이 수에 더한다 |
| `xr.hash(bytesOrString)` | → sha256 16진 문자열 또는 null | `Checksum.compute("sha256", …)` (값 대신 해시만 기록할 때) |
| `xr.objcStr(p)` | NativePointer → 문자열 | ObjC 브리지가 로드된 상태에서만 `new ObjC.Object(p).toString()` 을 `xr.str` 로 (원시값 포인터에 쓰지 않는다) |
| `xr.bridgeState(name)` | `"Java"\|"ObjC"\|"Swift"` → `absent\|served\|loaded` | 접근자 호출 없이 전역 상태만 확인 |
| `xr.bt(ctx, n)` | `ctx` Interceptor 의 `this.context`(선택), `n` 프레임 수(기본 12) | Java 브리지가 로드되어 있으면 Java 스택, 아니면 `Thread.backtrace` (브리지를 새로 로드하지 않음). 프레임은 200자 절단. 네이티브 스택은 반환한 배열을 그대로 `backtrace` 로 보내면 앱 모듈의 첫 프레임 번호가 `app_frame` 으로 함께 실린다 |
| `xr.ratelimit(key, perSec)` | 키, 초당 허용 수(기본 20) → bool | 토큰 버킷. false 면 송신을 생략하고, 생략 건수는 다음 메시지의 `dropped` 에 싣는다. 뒤이은 메시지가 없으면 1.5초 뒤 건수만 담은 `xraygun:dropped` 메시지로 보고 |
| `xr.once(key)` | 키 → bool | 첫 호출만 true (판정 메시지 1회 송신 등) |
| `xr.onRelease(fn)` | 함수 | Android 에서 스크립트를 내리기 직전에 한 번 부를 정리 함수 등록 (Java 훅을 되돌리기 전, `Java.use` 가능). UI 스레드 대기열에 넣은 `Runnable` 제거용 |
| `xr.javaUse(name)` | 클래스 이름 → 래퍼 또는 null | `Java.use` 의 예외를 null 로 |
| `xr.hookAll(cls, method, fn)` | 래퍼, 메서드 이름, `fn(args, retval, this)` → 후킹한 오버로드 수 | 모든 오버로드에 대해 원본 실행 뒤 `fn` 호출. 반환값은 바꾸지 않는다. 콜백 예외는 경고 로그로 흡수. `xr.applied(cls, method)` 를 대신 부르며, 일부 오버로드를 걸지 못한 대상은 `xr.require` 에서 미적용으로 센다 |
| `xr.attach(target, callbacks)` | 네이티브 주소, `{ onEnter(args), onLeave(retval) }` → listener | 한 함수에 셋째로 걸린 훅이 호출마다 상태를 남기면(`onEnter` 와 `onLeave` 를 함께 갖거나 `onEnter` 에서 `this` 에 값을 적으면) Frida 17.32.3 은 그 함수에 걸린 어느 훅의 `onLeave` 도 부르지 않는다(다른 스크립트의 훅 포함, Android arm64·Windows x64 확인). 그래서 시작용과 종료용을 나눠 걸어 스레드와 호출 깊이로 짝짓고, 콜백의 `this` 로는 별도 객체를 넘긴다. `onEnter` 에서 `this` 에 적은 값은 `onLeave` 로 이어지고, `returnAddress`·`context`·`errno`·`lastError`·`threadId`·`depth` 는 읽기와 쓰기가 Frida 의 호출 객체로 전달된다. 고전 스크립트에서는 전역 `Interceptor.attach` 도 이 함수를 거치므로 직접 불러도 된다(함수 하나만 넘긴 명령 단위 훅과 CModule 콜백은 그대로 전달). 프리루드가 없는 ESM 번들의 훅은 이 처리를 받지 못해, 같은 함수를 보는 다른 스크립트의 `onLeave` 까지 사라질 수 있다 |
| `xr.objcHook(cls, sel, fn)` | 클래스 이름, 셀렉터(`"- writeToFile:atomically:"`), `fn(args, retval, this)` → listener 또는 null | `ObjC.available` 과 클래스·셀렉터 존재를 확인한 뒤 `xr.attach(impl)`. `args` 는 네이티브 포인터 배열(`args[0]` self, `args[1]` _cmd, `args[2]` 부터 인자, 6개까지). 걸리면 `xr.applied(cls, sel)` 를 대신 부른다 |
| `xr.cHook(mod, sym, fn)` | 모듈 이름 또는 null, 내보내기 이름, `fn(args, retval, this)` → listener 또는 null | `Process.findModuleByName(mod).findExportByName(sym)`, 실패 시 `Module.findGlobalExportByName(sym)` (Frida 17 API). 걸리면 `xr.applied(sym)` 를 대신 부른다(모듈 이름 없음) |
| `xr.applied(owner, method)` | Java 래퍼 또는 이름 문자열, 메서드·셀렉터(선택) | 걸린 훅 1개를 대상 이름으로 기록. `xr.attach`·`implementation` 을 직접 쓴 훅만 부르면 된다 |
| `xr.require(targets)` | 대상 이름 배열 | 지원 OS 전 버전에 있어야 하는 훅 대상. 하나라도 걸리지 않으면 부분 관측(`훅 미적용: …`). `"A\|B"` 는 둘 중 하나면 충분. `xr.progress("hooked", …)` 보다 먼저 부른다 |
| `xr.gap(name)` | 표시할 이름 | 이 스크립트의 훅이 볼 수 없는 구현을 알린다(`관측 불가 구현: …`). `hooked` 를 이미 보냈으면 부분 관측으로 고쳐 다시 보내고, 같은 이름은 1회만 처리 |
| `xr.watchLibs(rx, probe)` | 파일 이름 정규식 또는 null, `probe(module)` → 표시할 이름 또는 null (선택) | 앱 모듈(`xr.isAppModule`) 가운데 이름이 `rx` 에 맞거나 `probe` 가 이름을 돌려준 것을 `xr.gap` 으로. 즉시, 3초 뒤, 이후 15초마다 확인 |
| `xr.ownExport(m, names)` | Module, 심볼 이름 배열 → `"모듈(심볼)"` 또는 null | 모듈 자신이 내보내는 첫 심볼 (의존 라이브러리의 심볼은 제외). `xr.watchLibs` 의 `probe` 용 |
| `xr.watchClasses(names)` | ObjC 클래스 이름 배열 | 적용할 때 없던 클래스가 나중에 생기면 `xr.gap("<클래스>(늦은 로드)")`. 15초마다 확인, `ObjC.available` 확인 뒤 사용 |
| `xr.isAppModule(path)` | 모듈 경로 → bool | 앱이 배포했거나 내려받은 모듈인지. iOS 는 앱 실행 파일 디렉터리 아래, Android 는 `/data`·`/mnt` 아래에서 경로 조각이 패키지 이름이거나 `<패키지>-` 로 시작 |
| `xr.fromApp(addr)` | 호출 지점 주소(`this.returnAddress`) → bool | 네이티브 호출 지점이 앱 모듈 안인지. 모듈을 알 수 없는 주소는 false |
| `xr.sdkCaller(addr)` | 호출 지점 주소 → bool | 이름이 알려진 크래시 수집·분석·엔진 라이브러리의 호출인지 (모듈 파일 이름 또는 심볼 이름의 고정 목록) |
| `xr.namedCaller(addr)` | 호출 지점 주소 → bool | 앱 실행 파일의 이름 있는 함수이고 알려진 SDK 가 아닌지. 심볼을 지운 배포 빌드는 false |
| `xr.platformFrame(line)` | Java 스택 줄(`at …`) → bool | 플랫폼·런타임·WebView 의 프레임인지 (`android.`, `androidx.`, `com.android.`, `java.`, `javax.`, `jdk.`, `kotlin.`, `kotlinx.`, `dalvik.`, `libcore.`, `sun.`, `org.chromium.`, 파일 자리가 `(chromium-` 인 WebView apk). 대상 앱의 패키지로 시작하면 false, 네이티브 프레임은 항상 false |
| `xr.logPlumbing(line)` | Java 스택 줄 → bool | 로그를 중계만 하는 프레임인지 (`android.util.Log`·`LogPrinter`·`LogWriter`·`PrintWriterPrinter`, `DatabaseUtils.dumpCursor` 같은 `android.*` 의 `dump*` 메서드, `com.android.internal.os.*PrintStream`, `com.android.internal.logging`, `java.io.PrintStream`, `java.lang.Throwable`, `java.util.logging`, `kotlin.io`, `timber.log`). 로그를 남긴 코드는 그다음 프레임이다 |
| `xr.generalCaller(frames, addr)` | `xr.bt()` 프레임 배열, libc 훅의 복귀 주소(선택) → bool | 앱 자신의 탐지·검사 로직이 불렀다고 볼 근거가 없으면 true → `undetermined` 태그를 붙인다. 프레임워크가 아닌 첫 Java 호출자가 앱 패키지, 같은 조직 접두, 알려진 탐지 라이브러리일 때만 false. `addr` 가 앱 모듈이면 `xr.sdkCaller(addr)` 결과를 쓰고, 그 밖의 모듈은 Java 파일 API 의 네이티브 구현(`libjavacore.so`·`libopenjdk.so`)일 때만 Java 스택을 본다 |
| `xr.hello()` | — | 시작 메시지 (프리루드가 자동 호출) |

관측 범위 보고: 미관측은 훅이 모든 경로를 보고 있을 때만 의미가 있다. 스크립트는 반드시 걸려야 하는 대상을 `xr.require` 로, 볼 수 없는 구현을 `xr.gap`·`xr.watchLibs`·`xr.watchClasses` 로
알리고 마지막에 `xr.progress("hooked", …)` 를 보낸다. 빠진 대상이나 볼 수 없는 구현이 있으면 프리루드가 `partial: true` 와
`detail`(`관측 불가 구현: …; 훅 미적용: …`, 종류마다 3개까지 표시하고 나머지는 `외 {n}건`)을 붙인다. 대상 이름 형식은 `xr.applied` 의 인자로 정해진다:

| 훅 | 부르는 형식 | 대상 이름 |
|---|---|---|
| Java (`xr.hookAll`, 래퍼) | `xr.applied(래퍼, "init")` | `javax.crypto.Cipher.init` (클래스와 메서드 사이 `.`) |
| ObjC (`xr.objcHook`, 클래스 이름 문자열) | `xr.applied("NSData", "- writeToFile:options:error:")` | `NSData - writeToFile:options:error:` (사이 공백) |
| 네이티브 (`xr.cHook`, 이름 하나) | `xr.applied("SecItemAdd")` | `SecItemAdd` |

```js
const Cipher = xr.javaUse("javax.crypto.Cipher");
const hooked = xr.hookAll(Cipher, "init", function (args) { /* xr.evidence(…) */ });
xr.require(["javax.crypto.Cipher.init"]);          // 걸리지 않으면 부분 관측
xr.watchLibs(/^lib(crypto|sodium)[.\w-]*\.so$/i);  // 앱에 포함된 네이티브 암호 라이브러리는 이 훅이 보지 못한다
xr.progress("hooked", { hooked: hooked, failed: hooked > 0 ? 0 : 1 });
```

`__XRAYGUN__` 상수(고전 스크립트) 또는 `xraygun:init` 메시지(ESM 번들, `recv("xraygun:init", …)`)로 전달되는 값: `{params, script, session, stage, platform,
package, apiLevel, osVersion, frida, maxEvents, mask}`.

## 7. 메시지 규약 xraygun.hook/1

모든 메시지는 `schema`(`xraygun.hook/1`), `kind`, `script`, `seq`, `ts`(기기 `Date.now()`, ms), `tid` 를 가진다. 호스트 `parse_message` 가 종류별 필수·선택
필드와 상한을 검사하고(`counts.invalid`, 스크립트당 처음 3건 로그 `잘못된 메시지 ({사유}) → 스키마 xraygun.hook/1 확인 [{script}]`), `schema` 가 없는 페이로드는
`evidence{api: "send", args: [json ≤ 1 KiB], tags: ["raw"]}` 로 보존한다(`counts.legacy`). `console.*` 출력은 `log` 이벤트, 잡히지 않은 JS 오류
(`type: error`)는 level `error` 의 `log` 이벤트가 되며 줄 번호는 프리루드 길이만큼 보정된다.

| kind | 필수 | 선택 | 수집기 동작 |
|---|---|---|---|
| `hello` | `fridaVersion, runtime, pid, arch, platform, deviceNow` | `bridges` | 상태의 `frida.server/runtime` 채움, 버전 정책 검사, 세션 첫 hello 에서 시각 차이 `skew_ms` 측정(2초 초과 시 경고), 로그 `스크립트 적용: {script} (Frida {ver}, {runtime})` |
| `evidence` | `api`(≤ 160), `args`(≤ 32개 × ≤ 512자) | `ret`(≤ 512), `tags`(≤ 16개, `^[a-z0-9:_-]{1,40}$`), `test`, `items`, `backtrace`(≤ 24 × 200자), `app_frame`(네이티브 스택에서 앱 모듈의 첫 프레임 번호), `extra`(깊이 ≤ 3, ≤ 4 KiB), `module` | 값 처리(8절) 후 버퍼 추가. `(api, sha1(args))` 가 같으면 `count`·`last_ts` 증가(새 태그 합집합, 라이브 관측의 `items` 힌트로 갱신해 복원된 옛 힌트 대체). 백트레이스는 첫 이벤트의 것을 유지하고, 다른 호출부는 `extra.callers` 에 5개까지 남긴다(플랫폼이 아닌 첫 Java 프레임 또는 `app_frame` 의 프레임; 목록이 차면 앱 패키지의 호출부가 마지막 SDK 호출부를 대신함). `extra` 의 `callers`·`dropped` 는 호스트가 쓰는 이름이라 스크립트가 보낸 값은 버린다. 판정 재실행을 유발하지 않음 (주기 평가) |
| `finding` | `status`(`pass\|review\|fail`), `summary`(≤ 300, `→` 없으면 ` → 스크립트 판정` 보강) | `items, test, api, args, tags, backtrace, extra` | probe/custom/technique 만 수락. observe 가 보내면 `log(warn)` 1회로 강등. 대상 항목의 `hook.observe` 행 재평가(2초 디바운스) |
| `verdict` | `item`, `status`, `summary` | `test`, `evidence`(≤ 40줄), `extra` | custom 만, 머리말 `items` 의 항목만 (그 외 `verdict 대상 항목이 머리말 items 에 없음: {item}` 로그). (스크립트, 항목)별 최신 값 유지, 행 재평가 |
| `log` | `level`, `msg`(≤ 1000) | — | `<이름>.log`; info/warn/error 는 엔진 로그 `hook` 분류 (스크립트당 초당 20건, 초과분 `… 외 {n}건 생략`) |
| `file` | `name`, `mime`, 바이너리 `data` 또는 `extra.text` | `items, test, note(≤ 300), size` | `hooks/<세션>/<스크립트>/<seq:06d>_<name>` 저장 (`hooks.max_file_bytes` 초과 시 `파일 증적 용량 상한 초과 → 저장 생략: {name}`). 텍스트 MIME 은 저장 전 같은 값 처리(`off` 는 원문), `.html/.htm/.js/.mjs/.svg/.xml/.xhtml/.shtml` 이름은 `.txt` 를 덧붙여 저장 |
| `progress` | `phase` | `hooked, failed, partial, detail(≤ 200), done, total` | `scripts[].progress`; `error`/`unsupported` 와 부분 관측, `hooked` 에 실린 `detail` 은 항목 증적 줄로 표시(`hooked` 의 `detail` 은 상태와 관측 시간을 바꾸지 않음). `hooked`·`idle` 이고 `partial` 이 아니며 훅이 1개 이상이면 연속 관측을 재기 시작하고(16절), 뒤에 온 `partial` 은 그 구간을 끝낸다 |

예 (스크립트가 보내는 페이로드, `mask_mode: off`; `full` 에서는 토큰 값이 `<masked:18>`):

```json
{"schema": "xraygun.hook/1", "kind": "evidence", "script": "prefs_sensitive_keys", "seq": 12, "ts": 1763040000123, "tid": 2301,
 "api": "android.app.SharedPreferencesImpl$EditorImpl.putString", "args": ["auth_token", "Zx9TfQ2pL7mN4vB8kQ"],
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
  이벤트는 CRYPTO-02, 해시는 CRYPTO-04, 난수는 CRYPTO-08, raw-key/keystore-param 은 STORAGE-04/CRYPTO-12; `biometric_android` 의 키 인증 유효 시간
  (setUserAuthenticationValidityDurationSeconds)은 AUTH-04·CRYPTO-12 에, 값이 -1 이 아니면 기기 자격증명으로도 키가 풀리므로 `device-credential` 태그와 함께
  AUTH-05 에도(-1 은 기본 태그만 있어 양호 근거로 세지 않도록 AUTH-05 에 보내지 않음); `crypto_params_ios` 의 `key-multiuse` 는
  CRYPTO-03 (Android·iOS 공통 행); `keychain_access_ios` 는 키 사용 조건 태그(`keychain-bound`·`user-presence`·`secure-enclave`)가 있는 이벤트만
  STORAGE-05·STORAGE-01·CRYPTO-12 에, 일반 조회·삭제·기록은 STORAGE-05·STORAGE-01 에만. `biometric_ios` 의 `keychain-bound` 는 CRYPTO-12 를 지목하지만
  CRYPTO-12 스펙은 `keychain_access_ios` 만 지정해 그 행에 집계되지 않음: `keychain_access_ios` 가 같은 SecAccessControlCreateWithFlags 호출을
  `keychain-bound`(사용자 존재 계열 플래그면 `user-presence` 추가)로, 인증 컨텍스트·조작 프롬프트·인증 UI 정책을 붙인 Keychain 조회·기록을
  `user-presence`(인자 `authContext=`)로 이미 기록하므로 중복 관측 배제). 지목된 항목 ID 가 체크리스트에 연결되어 있지 않으면
  `미연결 항목 {item} ({script}) → autobind 비활성 또는 체크리스트 스펙 없음, 로그로만 기록` 로그가 1회 남는다. 반대로 `items` 를 비워 보내는 이벤트는 플러그인이
  스펙 `scripts` 로 좁힌 버퍼에서만 집계하므로, 여러 머리말 항목이 공유하는 관측(`logging_android`·`logging_ios` 의 `verbose` → STORAGE-07·RESILIENCE-13)은
  그 항목 스펙마다 스크립트를 지정해야 행에 닿는다 (빠지면 `scripts/validate_checklist.py` 가 `scripts 에 없음` 경고).
- 예약 태그 `undetermined`: 관측은 했으나 판정할 수 없는 호출(일반 용도로도 쓰이는 API, 호출자를 알 수 없음, 보호 설정이 드러나지 않음)에 붙인다. 증적에는 남고 `양호` 의 근거로는
  세지 않는다. 같은 이벤트에 `fail_tags`·`patterns`·`review_tags` 가 맞으면 그 판정이 앞선다 (15절 3단계).
- 플랫폼이나 시스템 WebView 가 남긴 상세 로그는 `logging_android` 가 `verbose` 대신 `verbose-platform` 으로 표시한다(앱의 운영 빌드에서 없앨 수 없어 증적만 기록). 로그 중계 프레임을 건너뛴
  첫 호출자로 구분하며, 호출자를 모르거나 앱에 포함된 라이브러리·`printStackTrace`·네이티브 로그이면 `verbose` 그대로다.
- 잠금 항목(수동 판정 고정)에 대한 `finding`/`verdict` 는 버퍼에만 쌓이고 판정을 바꾸지 않는다 (`잠금 항목 {item} → 후킹 관측은 버퍼에만 축적, 판정 미변경`).
- 세션 종료(분리·재시작)는 연결된 모든 항목을 `by="hook-end"` 로 한 번 더 평가한다. 분리 뒤에는 버퍼에 남은 관측에 따른 `취약`·`확인필요` 와 확정 근거인 `양호` 는 유지되고, 이벤트가 없던 행과
  `pass_tags` 만으로 `양호` 였던 행은 스크립트가 내려간 상태이므로 `확인필요`(`관찰 스크립트 미적용({names} 대기) → 적용 후 재평가`)가 된다.

## 8. 마스킹 규칙

- 값 표시 방식은 `traffic.mask_mode` 하나로 정한다(후킹 전용 키 없음). 기본값 `off` 는 스크립트와 호스트 모두 값을 원문 그대로 보내고 저장한다: 길이 절단, 크기 상한, 바이너리 처리,
  제어 문자 표기만 남는다. 증적·jsonl·상태 파일·보고서에 비밀번호·토큰·개인정보 원문이 남으므로 화면과 보고서는 경고(`models.RAW_VALUES_WARNING`)를 함께 표시하고, 증적 디렉터리는
  보관 정책을 적용한다. `full` 과 `partial`(후킹에서는 `full` 과 같음)은 아래 1차·2차 마스킹을 적용한다.
- 태그·항목 힌트·판정은 모드와 무관하게 같다: 민감 여부는 `xr.value` 와 스크립트의 패턴으로 판단하고, 표시만 `xr.maskLike` 로 정한다. 마스킹 때문에 줄여 보내던 값은 `off` 에서
  원문으로 표시된다: 민감 키 아래 값, 식별자(IDFA·ANDROID_ID·IMEI·MAC), URL 쿼리 값과 딥링크 파라미터, 인텐트 extras 값, 인증 헤더 값, 키·IV 바이트(16진), Keychain 기록 값,
  SQL 리터럴, 입력 필드 값, WebView 메시지 본문. 스크립트가 처음부터 수집하지 않는 값(PBKDF 비밀번호·salt, 암복호화 평문, Keychain 조회 결과, 뷰 텍스트)은 어느 모드에서나 없다.
- `off` 에서 값이 붙어 길어진 목록(인텐트 extras, 딥링크 파라미터, SQLite 열, 인증 헤더, WebView 메시지 키)은 `xr.argList` 로 여러 인자에 나뉘어 표시된다.
- `off` 에서는 원문 인자가 중복 제거 키가 되므로 값만 다른 호출은 별도 이벤트로 남고, 마스킹 모드로 저장한 세션은 복원해도 `<masked:N>` 표기 그대로다.
- 1차 (`full`, 스크립트, `xr.str` → `xr.maskLike`): Bearer 토큰(스킴 유지), JWT(`eyJ…`), 16자리 카드번호, 주민등록번호, 휴대전화 번호, 이메일 형태를 `<masked:N>`
  (N = 원래 길이)으로 바꾼다. 인자는 256자에서 절단된다. 내장 스크립트는 여기에 더해 민감 키 이름 아래의 값 전체, 식별자(해시 접두만), URL 쿼리 값 등을
  스크립트 안에서 먼저 가린다.
- 2차 (`full`, 호스트, `protocol.mask_text`): `args`·`ret`·`summary`·`msg`·`extra`·`note`·`evidence` 의 모든 문자열에 프로젝트 민감 패턴
  (`checks.adb.SENSITIVE_PATTERNS`: 비밀번호·토큰·카드·주민번호 등)과 이메일·UUID/IDFA·ANDROID_ID(16자리 16진)·16자리 숫자 패턴을 적용해 `<masked:N>` 으로 치환한다
  (스킴 접두 유지, 길이 보존). `traffic.pii_markers` 값은 패턴 마스킹에 앞서 `<marker:k>` 로 치환된다. JWT(JWS 헤더.클레임[.서명],
  JWE)는 헤더·클레임이 JSON 으로 해석될 때 토큰 전체를 한 구간으로 가린다(서명 조각이 남지 않음; `{"jwt": "eyJ…"}`, `Bearer eyJ…`, `token=eyJ…` 처럼 긴 문자열 안의
  토큰도 대상). 이 모드에서 원문 값은 `ItemState.results`·jsonl·WS·UI 어디에도 도달하지 않는다.
- 모든 모드 공통: 제어 문자(C0·DEL·C1, 줄바꿈·탭·CR 제외)와 양방향 서식 문자는 저장 전에 `\\xNN`/`\\uNNNN` 표기로 바뀐다(`backtrace` 도 같음). `backtrace` 는
  200자 절단(코드 위치만). 플러그인이 만드는 요약·증적 줄은 생성 지점에서 한 줄로 정리된다
  (줄바꿈 `\\n`·`\\r` 표기).
- 입력 마커 태그: `sdk_data_android`/`sdk_data_ios` 처럼 머리말 `params` 에 `pii_markers` 키를 선언한 스크립트에는 서비스가 `traffic.pii_markers` 값을
  `params.pii_markers` 로 넘겨 준다(`hooks.params.<이름>.pii_markers` 나 스펙 `args` 로 덮어쓰기 가능). 값이 전달되어야 스크립트가 `marker` 태그를 붙일 수 있고,
  호스트 처리는 태그를 추가하지 않는다. `storage_writes_*`·`external_storage_android`·`backup_eligible_ios`·`logging_*` 도 이 키를 선언하며, 등록한 값(휴대폰번호는 0·82·+82 의 모든 표기)을
  이름이 없어도 민감한 값으로 본다. 이 가운데 `marker` 태그까지 붙이는 것은 `logging_*` 뿐이다. `sdk_data_android` 는 날짜와 점으로 나눈 네 숫자를 이름이나 문장이 생년월일·IP 주소를 가리킬 때만 `pii-pattern` 으로 표시한다(배포일·버전
  번호와 모양이 같음). 두 스크립트 모두 16자리 숫자는 카드사 앞자리와 검사 숫자(Luhn)가 맞거나 이름이 카드 번호를 가리킬 때만 카드 번호로 본다(주문번호·마이크로초 시각과 모양이
  같음). 이렇게 확인한 카드번호와 이름이 있는 주민등록번호에는 `id-number` 도 붙으며, 스토어 신고로 허용되는 전송이 아니므로 PRIVACY-09 는 `취약` 이다. `sdk_data_ios` 는 구분자나 국가번호 없이 숫자만 이어진 값을 국내 전화번호 모양이거나 키·셀렉터·다른 인자가 전화를 가리킬 때만 전화번호로 본다(epoch 시각과 모양이 같음).
  플로우 쪽에서도 마스킹 모드에서 애드온이 원본에서 가린 값(자격증명 키 아래 값)은 서버의 마커 비교 대상이 될 수 없다.
- 파일 증적: 텍스트 MIME(`text/*`, `application/json|xml|javascript|x-www-form-urlencoded|*+json|*+xml`)은 저장 전에 같은 호스트 처리를 거친다(`off` 는 원문). 바이너리는
  그대로 저장되므로 화면·메모리 덤프 류는 점검 권한이 확인된 기기에서만 남기고 보관 정책을 적용한다. `GET /evidence/` 는 이 파일들을 텍스트 또는 내려받기로만
  제공한다 (HTML/JS 로 실행되지 않음).
- 프로브 스크립트는 인자·반환 데이터의 길이와 sha256 접두를 보내고, `off` 에서는 `extra.arg_text`·`extra.ret_text` 에 원문을 더한다.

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
- 공유 훅 보정: `java.js` 는 파일과 sha256 을 그대로 두고 스크립트에 넣는 본문만 바꾼다. 브리지는 스크립트마다 따로 적재되고 바로 위 프레임이 자기 대체 메서드일 때만
  원본을 부르므로, 같은 Java 메서드를 두 스크립트가 후킹하면 서로를 번갈아 불러 스택이 넘치고 앱이 종료된다(Android 15 실기기 확인). 보정한 본문은 같은 메서드의 다른
  대체 메서드를 건너뛰며 자기 대체 메서드를 찾는다. `hooks.bridges_dir` 의 `java.js` 형식이 달라 보정할 수 없으면 `공유 훅 보정 미적용: …` 경고를 남기고 그대로 쓴다.
- 적용·해제 보정: 같은 본문에 네 가지를 더한다. (1) 해제 전 훅 되돌림 요청(`xraygun:release-hooks`)을 받으면 `Java.perform` 을 멈추고(타이머가 훅을 새로 걸지 못함)
  `xr.onRelease` 로 등록한 정리를 부른 뒤, 거는 중인 훅이 끝나기를 기다려 훅을 역순으로 되돌리고 `xraygun:hooks-released` 로 답하며, 대체
  메서드는 스크립트가 끝날 때까지 남긴다. (2) ART 진입 코드를 바꾸거나 되돌리는 동안 ART 스레드를 멈춘다(실행 중에 바꾸면 절반만 바뀐 코드를 실행해 앱이 종료된다).
  이미 멈춘 구간에서 다시 멈추지 않는 예외는 멈춘 스레드 자신에게만 적용한다.
  (3) 브리지가 해제되며 스레드를 VM 에서 분리할 때 저장해 둔 JNIEnv 를 지우고, 다른 스크립트가 그 스레드를 분리했으면 다시 연결한다.
  (4) 앱 재개 뒤로 미뤄진 `Java.perform` 본문을 실행하기 시작하면 `xraygun:hooks-started` 로 알린다. 호스트는 이 순서로 훅이 걸린 순서를 안다. 되돌릴 자리에 이미 원래 코드가 있으면
  다시 쓰지 않는다(arm64). 모두 화면을 계속 다시 띄우는 Android 15 실기기에서 앱 종료로 확인한 문제다.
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
이미 있는 파일은 덮어쓰지 않는다. `basic` 의 `xr.progress("hooked", { hooked: 0, failed: 0 })` 은 훅을 건 뒤 실제 개수로 바꾼다: 0 이거나 보고가 없으면 이 스크립트를 지정한 행은
(내장 스크립트와 함께 쓰는 행 포함) 미관측으로 `양호` 근거를 얻지 못하고 `확인필요` 로 남는다.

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
`verdict{review}` 수신 → 2초 안에 STORAGE-01 행 재평가 → 취약점 탭에서 연 STORAGE-01 의 `점검별 결과` 에 `[hh:mm:ss] 신규 android.app.SharedPreferencesImpl$EditorImpl.putString(auth_token, Zx9TfQ2pL7mN4vB8kQ) [prefs-write, sensitive]`
줄과 백트레이스가 표시된다. `traffic.mask_mode: full` 이면 값은 두 단계 마스킹을 거쳐 `<masked:N>` 으로만 남는다. 키 이름 목록은 `xraygun.yaml` 의 `hooks.params.prefs_sensitive_keys.keys`
로 바꿀 수 있다. 판정 기준: 행 판정은 스펙 스크립트가 STORAGE-01 에 보낸 `verdict` 상태와 태그 분류 결과(같은 스펙의 내장 스크립트가 남긴 `plaintext-sensitive`
취약 분류 포함)를 합친 최악값이다. `verdict` 가 (공동) 최악이면 그 최신 요약이 행 요약이 되고, 관측 증적이 더 나쁘면 증적이 판정을 정하며 `verdict` 는
`스크립트 판정(review) … (prefs_sensitive_keys) → 관측 증적(fail)이 우선` 증적 줄로 남는다 (사용자 스크립트의 `review` 가 내장 스크립트의 `fail` 을 가리지 않음, 설계 결정 B66).
따라서 `verdict` 로 행을 양호·확인필요에 묶어 둘 수는 없고 확정한 상태만 보낸다. `verdict` 가 없으면 기존 STORAGE-01
스펙의 태그 규칙(`fail_tags: [plaintext-sensitive]`, `prefs-write` 를 포함한 `review_tags`)·`absent_status: pass`·20초 주기로 평가된다.
미관측에 따른 `양호` 는 보조 근거이며, 행의 스크립트가 모두 훅 적용을 보고해야 하므로 추가한 스크립트도 예제처럼 `xr.progress("hooked", …)` 를 보낸다 (15절 5단계). `hook.observe` 스펙이 없는
항목을 머리말 `items` 로 지목하면 새 스펙(`scripts: [이름]`, `absent_status: review`, 30초 주기)이 붙고 로그는 `… (hook.observe)` 로 끝난다.

## 13. 작성 예제 2: iOS Objective-C 메서드 관측 (STORAGE-03)

`hooks/appgroup_writes.js` — App Group 공유 컨테이너 조회(`-[NSFileManager containerURLForSecurityApplicationGroupIdentifier:]`)와 그 경로 아래
`NSData` 파일 기록을 관측해 민감 추정 파일 이름이면 STORAGE-03 에 `review` 판정 메시지를 보낸다 (`xraygun hooks lint` 통과 확인본). 내장 체크리스트의
STORAGE-03 `hook.observe` 는 Android 스크립트(`external_storage_android`)만 지정하므로 iOS 대상에서는 `iOS 대상 스크립트 없음 (스펙 scripts: external_storage_android) → iOS 는 howto 의 수동 절차로 점검` skip 행이 보인다. 이 스크립트를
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
`xr.objcHook` 은 구현 주소에 거는 네이티브 훅이므로 같은 구현(IMP)을 공유하는 클래스 클러스터(`NSString`/`__NSCFString` 등)에서는 한 번만 붙인다. Swift 전용 API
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

검사 단계: (1) 머리말 해석 (`머리말 키 알 수 없음: {key}`, `items 형식 오류: {value}`, 알 수 없는 항목 ID 경고, 표준 색인에 없거나 다른 플랫폼 전용인 MASTG 테스트 ID 와 플레이스홀더 테스트만 인용한 경우 경고, `frida` 요구 버전 미충족 경고), (2) 종류 판별 — ESM 번들은 구문 단계를 건너뛰고
`ESM 번들 → 프리루드 미적용, 메시지 스키마 직접 준수 필요` 정보 표시, (3) 고전 스크립트는 `frida.attach(0).compile_script` (시스템 세션, QuickJS 컴파일만, 로드 없음)로
구문 검사 → `훅 스크립트 구문 오류 {file}:{line} → {message}`; frida 가 없거나 `attach(0)` 이 불가한 호스트에서는
`구문 검사 생략 (frida.attach(0) 불가: {reason}) → 정규식 검사만 수행` 경고 후 계속, (4) Frida 16 → 17 휴리스틱과 GumJS 미지원 전역 (9절), (5) `mode: observe` 의
`xr.finding(`/`xr.verdict(`/`"kind": "finding"` 사용 → 오류 `관측 스크립트는 finding/verdict 송신 불가 → mode: custom 또는 probe 지정`, (6) 브리지·플랫폼 일관성,
(7) `recv().wait()` 경고, (8) 코드 줄의 템플릿 자리표시자(`__CLASS__` 등 `__대문자__` 토큰; 주석과 `__XRAYGUN__`·`__BRIDGE_GLOBALS__` 제외) → 오류
`템플릿 자리표시자 미치환: {token} → 실제 값으로 교체 후 재검사` (`LINT_RULES_VERSION = 3`, 캐시 키). 오류가 하나라도 있으면 종료 코드 1.

```
$ xraygun hooks lint tests/fixtures/hooks/*.js
bad_script:3: 오류: 훅 스크립트 구문 오류 bad.js:3 → SyntaxError: function name expected
esm_bundle:1: 정보: ESM 번들 → 프리루드 미적용, 메시지 스키마 직접 준수 필요
module16:6: 경고: Frida 16 전용 API 사용 (Module.findExportByName) → Process.getModuleByName(...).findExportByName 또는 Module.findGlobalExportByName 로 변경 권고
module16:7: 경고: Frida 16 전용 API 사용 (Module.findBaseAddress) → Process.getModuleByName(...).findBaseAddress 또는 Module.findGlobalExportByName 로 변경 권고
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
- `method: manual` 이고 점검이 없던 항목은 그 세션 동안 `hybrid` 로 승격된다. 스펙이 `item.checks` 안에 있으므로 대시보드·TUI·보고서에 일반 행으로 보이고
  `xraygun items` 는 변경 전 체크리스트를 보여 준다 (파일은 수정하지 않음).
- 대상은 프로젝트의 observe·custom 모드 스크립트다. 내장 스크립트의 머리말 `items` 는 자동 연결 대상이 아니고(체크리스트 `hook.*` 스펙이 명시적으로 참조),
  probe·technique 스크립트의 `items` 는 판정 보류(5절)와 메시지 라우팅에만 쓰인다. 해당없음 항목은 건너뛰며, 이미 `hook.observe` 스펙이 있으면 로그는
  `사용자 스크립트 자동 연결: {script} → {item} (hook.observe, 기존 스펙에 추가)` 이다.

`hook.observe` 판정 (주기 실행마다 세션 버퍼 전체를 다시 평가, 멱등):

1. `ensure_loaded(scripts)` 로 적용 상태를 확인하고 `snapshot(scripts)` 을 읽는다. 적용 실패한 스크립트는 `[{name}] 적용 실패: …` 증적 줄, 전부 실패면 `오류`.
2. 후보 이벤트 = `items` 가 비어 있거나 이 항목을 포함하는 `evidence`/`finding` (`duration` 파라미터가 있으면 최근 구간만).
3. 이벤트별 분류 (먼저 맞는 규칙 적용): `finding` 의 status > `fail_tags` 일치 → `fail`
   (같은 세션 버퍼 어디든 `fail_tags_unless` 태그가 있으면 `review` 로 강등) > 스펙에 `fail_known_secrets: true` 가 있고 인자에 아는 비밀번호·PIN(등록했거나 로그인 통신에서 본 값)이나 등록한 주민등록번호·카드번호가 그대로 있음 → `fail` > `patterns`(`api`·`args`·`ret` 정규식) 일치 → `pattern_status` > `review_tags` → `review`
   > `undetermined` 태그 → `review`(`other_status: pass` 행에서는 세지 않음) > `pass_tags` → `pass` > 그 외 → `other_status`(`review` 기본, `pass` 는 존재 기반 MASTG 테스트, `ignore`).
4. 행 판정 = 스펙 스크립트가 이 항목에 보낸 `verdict` 상태와 분류 결과를 합친 최악값(`fail > review > pass`). `verdict` 가 (공동) 최악이면 요약은 그 상태의 최신
   `verdict` 메시지이고, 관측 증적이 더 나쁘면 분류 요약이 앞서며 더 나은 `verdict` 는 증적 줄 `스크립트 판정({status}) {요약} ({script}) → 관측 증적({final})이 우선` 로
   남는다 (설계 결정 B66: `verdict` 는 행을 더 나쁘게만 만들 수 있다). `evidence_only: true` 면 항상 `review`.
   - `pass_tags` 만으로 나온 `양호` 는 좋은 사례를 보았다는 뜻일 뿐 나머지 경로를 말해 주지 않으므로 보조 근거다. 관측 공백(5단계의 미적용·훅 0개·부분 관측·반복 종료)이나 호스트 유입 상한의 폐기가 있으면 `확인필요`.
   - 존재 확인 행(`other_status: pass`)의 관측, `finding{pass}`·`verdict{pass}` 는 확정 근거다. 스펙에 `support_only: true` 가 있으면 보조 근거로 낮춘다. 내장 체크리스트의 존재 확인 행(CRYPTO-13, CODE-04, RESILIENCE-01·02·04·18)에는 모두 이 표시가 있어, 탐지 로직을 관측해도 항목이 `양호` 가 되지는 않는다.
   - 존재 확인 행에서 `undetermined` 이벤트만 있으면 `확인필요`(`일반 용도로도 쓰이거나 호출자를 확인하지 못한 API 호출만 관측({n}건; {apis}) → 탐지·검사 로직 여부 수동 확인`). 그 밖의 행에서는 좋은 사례가
     함께 있어도 `확인필요` 이고, 구체적인 약점이 없으면 요약은 `보호 설정이 드러나지 않는 호출 관측({k}건; {apis}) → 설정 미확인, 재설치·재로그인으로 항목을 새로 만든 뒤 재점검`.
   - 보조 근거(`data.support_only`)는 행 상태가 `양호` 여도 항목을 확정하지 못한다. 표시가 없는 `양호` 행이 하나도 없으면 항목은 `확인필요` 다.
5. 분류된 이벤트가 없으면(`other_status: ignore` 로 제외된 이벤트만 있는 경우 포함, `absent_summary` 의 `{n}` 은 그 제외 건수) 부재로 평가한다. 아래 조건을 모두 채워야
   `absent_status`/`absent_summary`(기본 `관련 API 호출 미관측(세션 {s}초) → 기능 수행 후 재점검`)가 적용되고, 이때의 `양호` 는 항상 보조 근거다.

   | 조건 | 채우지 못하면 (`확인필요`) |
   |---|---|
   | 행의 스크립트가 모두 적용됨 | `관찰 스크립트 미적용({names} 대기) → 적용 후 재평가` (세션 분리 뒤 포함) |
   | 훅이 1개 이상 걸림 (`unsupported`·`error` 아님) | `관찰 스크립트 훅 미적용({script}: {detail}) → 미관측을 양호로 볼 근거 없음` |
   | 부분 관측(`partial`) 보고 없음 | `관찰 스크립트 부분 관측({script}: {detail}) → 미관측 범위 수동 확인` |
   | 앱이 반복해서 종료되지 않음 | `앱 프로세스 반복 종료 {n}회(최장 연속 관측 {s}초) → 관측 공백, 종료 원인 확인 후 재평가`: 프로브와 무관한 종료 중 `min_session_seconds` 보다 짧은 구간이 2회 이상이고 지금 구간도 그보다 짧을 때 |
   | 훅 적용 결과(`progress`)를 받음 | `관찰 스크립트 적용 결과 미수신({names}) → 훅 적용 범위 확인 후 재평가` (부착 시간이 `min_session_seconds` 이상일 때. 그 전에는 마지막 행의 대기 문구) |
   | 호스트 유입 상한(16절)에서 버린 메시지가 없음 (로그 출력 제외) | `수집 상한 초과로 메시지 {n}건 폐기 → 폐기분에 해당 호출이 있었는지 확인 불가, xraygun hooks restart 후 재점검`. 스크립트 안의 `xr.ratelimit` 폐기는 반복 호출을 줄인 것이라 해당하지 않는다 |
   | 연속 관측이 `min_session_seconds`(기본 120초) 이상이고 세션에 앱 이벤트가 1건 이상 | `관찰 {s}초, 앱 이벤트 {n}건 → 세션 지속 후 재평가` |

   위에서부터 먼저 해당하는 사유를 보인다. 연속 관측은 스크립트가 훅을 모두 건 뒤 끊기지 않고 관측한 가장 긴 구간(`observed_s`)이며 행의 스크립트 중 가장 짧은 값을 쓴다. 재부착 앞뒤 구간은
   더하지 않고, 복원·병합한 세션의 관측 시간도 세지 않는다. `absent_status: review` 행은 스크립트 전부 미적용과 마지막 조건만 확인하며, 부착 시간이 기준을 넘겼는데도 연속 관측이 모자라면
   대기 문구 대신 위의 사유를 보인다.
6. 요약 템플릿 `summary_fail/summary_review/summary_pass/absent_summary` 의 자리표시자: `{n}` 이벤트 수, `{k}` 해당 상태로 분류된 수, `{u}` 고유 이벤트 수,
   `{d}` 폐기 수(행의 스크립트 전체에서 빈도 제한·유입 상한·파일 상한으로 실제 버린 건수), `{e}` 버퍼 밖 수(링 버퍼에서 밀려났으나 jsonl 에 보존된 건수), `{s}` 부착 초(`absent_summary` 에서는 최장 연속 관측 초),
   `{tags}` 상위 태그 3개, `{apis}` 상위 API 3개(둘 다 `summary_fail`·`summary_review` 에서는 `{k}` 로 센 이벤트의 것), `{scripts}`. `undetermined` 이벤트는 `summary_pass` 의 `{n}` 과, 구체적인 관측이 함께 있을 때의 `{k}` 에서 뺀다. `→` 가 없으면 기본 판단 절을 덧붙인다. `absent_status: pass` 의 `absent_summary` 판단 절은 `이상 없음` 처럼 단정할 수 없다
   (검증기가 없음·미사용·미적용·정상·안전·양호 끝맺음을 거부): 미관측은 점검자가 그 기능을 수행하지 않았을 가능성을 포함하므로
   `… 미관측(세션 {s}초) → 수행한 기능 범위에서 … 미확인, … 수행 후 재평가` 형태로 쓴다.

`hook.probe` 판정 (RESILIENCE-10, 유예 `grace_seconds` 기본 20초; 프로브 미적용이면 `확인필요`):

| 관측 | 행 판정 |
|---|---|
| 프로브 콜백(`finding{fail}`·`probe-callback`) 수신 | `취약`. 콜백을 받은 뒤라도 유예 안에 앱이 종료되면 아래 종료 규칙을 따른다 |
| 유예 동안 콜백도 종료도 없음 | `확인필요` (민감 API 를 쓰는 기능 수행 후 재점검) |
| 유예 안에 크래시 없이 종료, 세션에서 1회 | `양호`, 보조 근거 |
| 유예 안에 크래시 없이 종료, 같은 세션에서 2회 이상 | `양호`, 확정 근거 (방어 대응 관측, 우회 가능성은 별도 평가) |
| 유예 안에 크래시 종료 (1회라도 있으면 횟수와 무관) | `확인필요`: `프로브 적용 직후 크래시 종료(reason={reason}, {ms}) → 훅 충돌과 방어 대응 구분 불가, 크래시 보고 확인` |
| 프로브 없이도 비슷한 시간(프로브로 종료된 구간 중 가장 긴 부착 시간의 2배 이하)에 종료된 적 있음 | `확인필요`: `프로브 없이도 부착 뒤 {s}초에 종료 {n}회 → 방어 대응으로 단정 불가, 종료 원인 확인 후 새 세션에서 재점검` |
| 콜백 없이 유예가 지난 뒤 종료 | `확인필요` (방어 대응으로 단정 불가) |
| 프로브 적용 전, 부착 뒤 5초 안에 관측 없이 종료(`startup_terminated`) | `양호`, 보조 근거. 크래시 종료면 `확인필요` |

크래시 종료는 크래시 보고에 네이티브 시그널·Frida 흔적이 있거나 앱이 스스로 끝냈다는 탐지 문구가 없는 종료다. 보고 없이 끝난 종료는 크래시로 보지 않는다.

전제 조건: 서비스 비활성 → `skip`(`후킹 서비스 비활성(hooks.enabled: false) → 후킹 점검 미수행`), 서비스 오류 → `오류`, 스펙 `scripts` 가 전부 다른 플랫폼용(양 플랫폼
항목에 한쪽 플랫폼 스크립트만 지정, 내장 체크리스트의 STORAGE-03·PLATFORM-12/15/16·CODE-12 iOS 행)이면 `skip`(`{플랫폼} 대상 스크립트 없음 (스펙 scripts: …) →
{플랫폼} 는 howto 의 수동 절차로 점검`; 존재하지 않는 참조만 `오류`), 미부착 상태에 버퍼가 비어 있으면 `skip`
(`후킹 세션 미부착({state_ko}: {detail}) → 부착 후 재평가`, 앱 대기 상태는 `후킹 세션 미부착(앱 대기: {package} 미실행) → 앱 실행 후 재평가`, 대상 패키지가 기기에 없으면 `후킹 세션 미부착(패키지 미검출: {package}) → 패키지명 오타 또는 미설치, …`, 미부착(idle)은 `후킹 세션 미부착({detail}) → 부착 후 재평가 (xraygun hooks attach)`; 항목은 `미점검` 유지), 분리됐어도 버퍼가 있으면 계속 평가(`세션 분리(…) → 분리 전 관측 버퍼로 평가`; 이벤트가 없거나 `pass_tags` 관측만 있는 행은 `확인필요`),
부착 직후 종료(`startup_terminated`)면 관측이 없는 `hook.observe` 행은 `확인필요`(RESILIENCE-10/19 참조)이고 버퍼에 관측이 있으면 그 관측으로 판정하며 증적에 종료 사실을 적음, 우회 스크립트 보류(5절). 증적 줄 형식: 첫 줄 `첫 점검 … | 세션 … | 부착 {N}초 | 이벤트 {n}건
(세션 전체, 고유 {u}건, 스크립트 폐기 {d}건, 버퍼 밖 {e}건 (파일 보존))`(버퍼 밖 절은 링 버퍼에서 밀려난 이벤트가 있을 때만, `duration` 을 지정한 행은 `세션 전체` 대신 `최근 {duration}초`; `첫 점검` 은 이 행을 처음 점검한 시각이며 그 전의 이벤트도 센다), 앱 프로세스가 종료된 적이 있으면
`앱 프로세스 종료 {n}회(부착 뒤 {s}초) → 재부착 구간은 연속 관측으로 합산하지 않음`, 복원 시 `복원 세션 {old} 포함 ({n}건)`, 부분 관측 `[{name}] 부분 관측: {detail}`, 이벤트 `[hh:mm:ss] 복원 신규 api(args) → ret [tags] ×count`(`복원`·`신규` 는 해당할 때만) + 들여쓴 백트레이스 3줄(모두 플랫폼 Java 프레임이면 첫 앱·SDK 프레임 1줄 추가) + 같은 인자로 병합된 호출의 `다른 호출부: …`(5개까지, 5개가 찼으면 `다른 호출부(5곳까지 기록): …`). 이벤트는 취약·확인필요·양호 근거 순이고, 같은 상태에서는 규칙에 걸린 이벤트, 어느 규칙에도 걸리지 않은 이벤트, `undetermined` 순이며 그 안에서는 최신순이다. `keep` 을 넘으면 `고유 이벤트 {u}건 중 일부 표시 (판정에 쓰인 이벤트 먼저)` 줄이 앞에 붙는다(항목 증적은 행마다 앞 40줄이라 실제 표시 건수는 `keep` 보다 적을 수 있음). 취약 규칙이 있는 행이 취약 이벤트 없이 `확인필요` 인데 호스트 유입 상한에서 버린 메시지가 있으면 `수집 상한 초과로 메시지 {n}건 폐기 → 취약 호출이 폐기분에 있었는지 확인 불가`,
마지막 줄 `증적 파일: hooks/{session}/{script}.jsonl`. `data` 에는 `session_id, restored_from, scripts, events, unique, dropped, counts, tags, bypass_active,
signals, files` 가 실리고, 보조 근거인 `양호` 에는 `support_only: true` 가 더해진다.

## 16. 세션 복원·재시작·병합

- 세션 id 는 첫 부착 시 `hk-<YYYYmmdd-HHMMSS>-<pid>` 로 정해지고 attach 모드 재부착은 같은 id 를 유지한다 (`session.json` 의 `attachments[]`).
  증적 디렉터리 `evidence_dir/hooks/<세션 id>/`: `session.json`(schema `xraygun.hooks/1`: package, device, platform, started, attached_seconds, skew_ms,
  restored_from, attachments, timeline), `<스크립트>.jsonl`(값 처리를 거친 이벤트 1줄씩; 중복 병합 건수는 100회 단위마다 즉시, 그 사이 변화는 10초 주기와 세션 종료 시
  `evidence_count` 줄로 기록하며 다른 호출부(`callers`)와 스크립트의 누적 폐기 수(`dropped`, 그중 유입 상한 몫 `host_dropped`)도 같은 줄에 싣고, 이전 세션에서 이월한 파일의 새 경로는 `evidence_path` 줄로 기록), `<스크립트>.log`, `<스크립트>/<seq:06d>_<파일명>`, `crash_<ts>.txt`(1 MiB 이하), `lint-cache.json`(hooks/ 바로 아래). 오래된 세션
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
  상태의 `restored_from`·`counts.restored` 로 확인한다. 설정 파일 수정 뒤 서버를 다시 시작해도 그날의 관측이 사라지지 않으며, 복원한 이벤트도 같은 규칙으로 판정한다
  (`pass_tags` 관측만 있는 행은 스크립트가 다시 적용될 때까지 `확인필요`). `signals.restored_seconds` 는 표시하는 부착 시간에만 합산된다. 부재 판정의 연속 관측에는 세지 않으므로 이벤트가 없던 행은 새 세션에서 `min_session_seconds` 를 다시 채워야 한다.
- 재시작 뒤 이전 결과: 서버를 다시 시작한 뒤 앱을 기다리거나 후킹 서비스 오류(frida-server 없음, 버전 불일치, 연결 실패)로 점검하지 못한 행은 같은 빌드에서 판정한 이전 결과를 유지하고, 점검하지 못한 이유를 항목 비고의 `미수행` 에 적는다.
- 복원 시점·병합 체인: 복원은 서비스 시작 직후(앱 대기 중에도) 이루어지며 `target.device` 가 비어 있으면 같은 패키지의 최신 세션(기기 무관)을, 지정돼 있으면
  같은 기기의 세션을 고른다(최신 3개 후보, 이벤트 없는 세션은 건너뜀). 첫 부착에서 새 세션 id 가 정해지면 복원·병합한 이벤트가 새 세션의 `<스크립트>.jsonl` 에도
  기록되고 `file` 증적도 부착 뒤 배경 작업으로 새 세션 디렉터리에 이월되어(하드 링크, 불가하면 복사) 다음 복원은 체인을 따라가지 않는다. `session.json` 의 `attached_seconds` 는 누적값(이 세션의 `live_seconds` + 복원·병합 세션의 `restored_seconds`),
  `merged_sessions` 는 버퍼에 병합된 세션 목록이며 부착 중 주기적으로 갱신된다. 같은 초에 재시작하면 세션 id 에 `-n` 접미사가 붙는다.
- 이벤트 참조(`hooks pin SEQ --session ID`, REST `<세션>:<seq>`): 세션을 생략하거나 현재 세션이면 버퍼에서, 다른 세션이면 그 세션의 jsonl 에서 찾는다.
  증적 지정은 항상 세션을 붙여 저장한다. 첫 부착 전(앱 대기 중)에 복원된 이벤트를 대시보드에서 지정하면 원본 세션의 참조로 저장된다.
- 유입 상한: 스크립트별 초당 500건(순간 1000건)을 넘는 `evidence`·`log`·`file`·원시 `send()`·console 메시지는 버린다(`counts.dropped` 에 세고, 찾던 호출이었을 수 없는 `log`·console 을 뺀 수는 스냅샷의 `host_dropped` 에도 셈, 로그 1회
  `후킹 이벤트 유입 과다 ({script}: 초당 500건 초과) → 초과분 폐기`; `hello`·`progress`·`finding`·`verdict` 와 폐기 건수 메시지 `xraygun:dropped` 는 예외). 폐기 수는 복원한 세션에도 같은 값으로 이어진다. `<스크립트>.jsonl`·`.log` 는 파일당 64 MiB,
  `file` 증적은 세션당 256 MiB 까지 기록한다(초과 시 파일 기록만 중단, 버퍼 축적은 계속, 로그 1회). 핫 패스는 `xr.ratelimit` 로 미리 줄인다.
  링 버퍼에서 밀려난 이벤트는 폐기가 아니라 `counts.evicted` 로 따로 세며(세션 디렉터리가 정리되기 전까지 jsonl 에 남아 증적 참조 조회·`hooks pin` 에서 읽힘) `hook.observe` 증적 첫 줄에
  `버퍼 밖 N건 (파일 보존)` 으로 표시된다. `스크립트 폐기 {d}건` 은 실제 유실만 뜻하며, 항목이 아니라 행의 스크립트 전체에서 센 수다.
- 부재 판정 근거: 플러그인이 보는 `events_total` 은 앱 동작에서 나온 `evidence`·`finding`·`verdict` 만 세고(복원 포함) `hello`·`progress`·`log` 는 세지 않는다
  (`hooks status` 의 관찰 건수는 버퍼 전체). 관측 시간은 아래 상태 키의 연속 관측으로 재고, 누적 부착 시간(`attached_seconds`)은 쓰지 않는다 (조건은 15절 5단계).
- 연속 관측과 종료 이력 (`xraygun hooks status --json`, `GET /api/hooks`):

  | 상태 키 | 값 |
  |---|---|
  | `scripts[].observing_s` | 지금 이어지는 연속 관측 초. 스크립트가 적용된 상태에서 부분 관측도 훅 0개도 아닌 `progress` `hooked`·`idle` 을 받으면 시작하고, 분리·해제나 부분 관측·훅 0개·`error`·`unsupported` 보고에서 끝난다 |
  | `scripts[].observed_s` | 이 세션에서 가장 긴 연속 관측 초 (지금 구간 포함) |
  | `terminations` | 앱 프로세스 종료로 끝난 부착 구간의 목록 `{seconds, probe, crash}` (최근 50건). `seconds` 부착 뒤 종료까지의 초, `probe` 프로브 유예 안의 종료인지, `crash` 크래시 요약 또는 null. USB 단절·요청 분리는 넣지 않는다 |

  재부착하면 `observing_s` 는 0 부터 다시 재고 `observed_s` 와 `terminations` 는 유지된다. 셋 모두 `hooks restart` 에서 비워진다. `terminations` 는 `session.json` 에 저장하지 않으므로 서버를 다시 시작하면 빈 목록에서 시작한다
  (프로브 반복 종료는 같은 서버 실행 안에서 재현한다).
- 재시작 (`xraygun hooks restart`, `POST /api/hooks/restart`, 대시보드 `앱 다시 시작`, TUI `a` 의 `다시 시작`): 이전 세션의 연결 항목을 `hook-end` 로 한 번 평가하고 스크립트를 해제한 뒤 버퍼를
  비우고(복원 없음, 연속 관측과 `terminations` 포함) 새 세션 id 로 다시 부착한다 (`후킹 세션 재시작: 새 세션 {new} (이전 관측 버퍼 초기화, 증적은 hooks/{old}/ 에 보존)`). 앱 데이터를 초기화하거나
  다른 계정으로 다시 시작할 때 쓴다. 새 빌드를 설치했을 때도 재시작해 관측 버퍼를 비우고 캡처 세션도 새로 시작한다. 이전 빌드에서 시작한 세션(복원한 세션 포함)을 읽은 점검은
  `이전 빌드 관측` 으로 표시되고 양호 근거가 되지 않는다.
- 병합 (`xraygun hooks import SESSION_ID`, `POST /api/hooks/import {"session"}`): 지정한 이전 세션의 관측을 현재 버퍼에 합친다
  (`후킹 관측 병합: 세션 {id}, 이벤트 {n}건 → 현재 세션 {cur}`; 404 `복원할 후킹 세션 없음`, 409 `패키지 불일치: {pkg} ≠ {target}`). 현재 세션·이미 병합된 세션은
  409 `이미 병합된 후킹 세션: {id}`, 병합 체인이 겹치는 세션은 409 `이미 병합된 후킹 세션 포함: … → 겹치지 않는 세션만 병합 가능` 으로 거부하며 세션 id 는
  `hk-YYYYmmdd-HHMMSS-pid[-n]` 형식만 받는다(디렉터리 탈출 불가).
- 항목 초기화(`xraygun set ITEM pending`, 대시보드 `결과 지우기`, TUI `:` 명령 `판정과 결과 지우기`)는 플러그인 상태(`since`, `seen`, 라우팅 디바운스)만 비우고 관측 버퍼는 유지한다.
  다음 평가가 같은 버퍼로 같은 판정을 돌려주므로 "관측을 지우고 다시 보기" 는 `hooks restart` 로 한다.
- 수동 지정 증적: `xraygun hooks pin SEQ --item ID [--session ID] [--note TEXT]` 는 이벤트 `<세션>:<seq>` 를 항목의 `pinned` 목록에 넣는다 (대시보드 후킹 탭의
  `이 호출을 증적으로 지정` 버튼, TUI `p` 키와 같음). 집계·초기화에도 유지되며 보고서의 항목 설명에 `점검자가 고른 증적` 으로, 판정 기록에 `수동 지정 증적` 줄로 실린다. 세션을 재시작하면 이전 세션 이벤트는 `--session` 으로 지정해야 찾는다.


## 17. 내장 스크립트 카탈로그와 태그

내장 스크립트 59개(Android 31, iOS 28; 관측 57, 프로브 2)는 패키지 데이터 `xraygun/hooks/builtin/*.js` 로 제공되며 `xraygun hooks list --builtin` 으로 나열한다.
우회(technique) 스크립트를 내장할 때는 `xraygun/hooks/builtin/bypass_<대상>_<platform>.js` 에 `mode: technique` 로 추가한다. 체크리스트의 `hook.observe` 스펙은 아래 태그를 `fail_tags`/`review_tags`/`pass_tags`/`fail_tags_unless` 로 참조하고,
`hook.probe` 스펙은 `hook_detection_probe_<platform>` 을 참조한다. 공통 태그: `sensitive`(값이 스크립트 안의 민감 패턴에 일치), `raw`(규약 없는 `send()` 페이로드),
`unsupported`(이 OS 버전에 API 없음), `undetermined`(판정할 수 없는 호출, 7절·15절). 공통 태그는 표의 송신 태그 열에 적지 않는다. 각 스크립트의 설명과 문서화된 파라미터는 파일 머리말(`description`, `params`)과 `xraygun hooks list --builtin --json` 에서 읽는다.
아래 표의 행은 `python scripts/validate_checklist.py --hooks-table` 의 출력(머리말 `platforms`·`mode`·`items` 와 검증기 `SCRIPT_TAGS` = 내장 스크립트 시험의 태그 어휘)이며
`tests/test_checklist_patterns.py` 가 문서와 대조하므로 스크립트의 태그·머리말을 바꾸면 표도 다시 생성한다.

| 스크립트 | 플랫폼 | 모드 | 연결 항목 (머리말 items) | 송신 태그 |
|---|---|---|---|---|
| `accessibility_android` | android | observe | PLATFORM-16, PLATFORM-15 | `a11y-setting`, `hierarchy`, `overlay-protection`, `sensitive-view-not-protected`, `sensitive-view-unconfirmed`, `unsupported` |
| `biometric_android` | android | observe | AUTH-04, AUTH-05, AUTH-06, CRYPTO-12 | `biometric`, `cryptoobject`, `device-credential`, `invalidate-false`, `invalidate-true`, `no-confirmation`, `no-cryptoobject`, `validity-positive` |
| `clipboard_android` | android | observe | PLATFORM-03 | `clipboard`, `contact-or-code`, `is-sensitive-flag`, `sensitive` |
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
| `logging_android` | android | observe | STORAGE-07, RESILIENCE-13 | `log`, `marker`, `pii-candidate`, `sensitive`, `verbose`, `verbose-platform` |
| `network_apis_android` | android | observe | NETWORK-01, NETWORK-03, AUTH-02 | `auth-header`, `cleartext`, `connect`, `loopback`, `plain-socket`, `proxy-set`, `url`, `weak-tls` |
| `notifications_android` | android | observe | PLATFORM-12 | `notification`, `private-visibility`, `sensitive` |
| `permissions_android` | android | observe | PRIVACY-01 | `permission-request`, `rationale`, `sdk-caller` |
| `pinning_observe_android` | android | observe | NETWORK-06 | `pin-config`, `pin-fail`, `pin-ok` |
| `root_detection_android` | android | observe | RESILIENCE-01 | `root-check`, `root-check-exec`, `root-check-file`, `root-check-generic`, `root-check-native`, `root-check-package`, `root-check-prop` |
| `screen_lock_android` | android | observe | CRYPTO-13 | `screen-lock-check` |
| `screenshot_flags_android` | android | observe | PLATFORM-13 | `secure-cleared`, `secure-set` |
| `sdk_data_android` | android | observe | PRIVACY-09 | `id-number`, `marker`, `pii-pattern`, `sdk-call` |
| `storage_writes_android` | android | observe | STORAGE-01 | `crypto-op`, `encoding-op`, `encrypted-prefs`, `file-create`, `plaintext`, `plaintext-sensitive`, `prefs-write`, `sqlite-write` |
| `strictmode_android` | android | observe | RESILIENCE-13 | `strictmode`, `strictmode-lib`, `strictmode-policy` |
| `text_fields_android` | android | observe | PLATFORM-11 | `cache-eligible`, `card-field`, `input-type`, `no-suggestions`, `one-time-code`, `password`, `personal-field`, `unmasked`, `unmasked-toggle` |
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
| `pasteboard_ios` | ios | observe | PLATFORM-03 | `contact-or-code`, `expires`, `general`, `local-only`, `named`, `pasteboard`, `sensitive` |
| `pinning_observe_ios` | ios | observe | NETWORK-06 | `manual-pin-compare`, `pin-config`, `pin-fail`, `pin-ok` |
| `protected_resources_ios` | ios | observe | PRIVACY-02 | `protected-resource`, `purpose-key-missing`, `purpose-key-present`, `sdk-caller` |
| `random_ios` | ios | observe | CRYPTO-08 | `insecure-random`, `secure-random` |
| `screen_lock_ios` | ios | observe | CRYPTO-13 | `screen-lock-check` |
| `sdk_data_ios` | ios | observe | PRIVACY-09 | `id-number`, `marker`, `pii-pattern`, `sdk-call` |
| `storage_writes_ios` | ios | observe | STORAGE-01 | `appgroup`, `coredata`, `encrypted-store`, `file-write`, `plaintext`, `plaintext-sensitive`, `realm`, `sqlite`, `userdefaults` |
| `text_fields_ios` | ios | observe | PLATFORM-11 | `cache-eligible`, `card-field`, `one-time-code`, `personal-field`, `secure`, `sensitive-field`, `sensitive-field-cache-eligible`, `sensitive-field-unmasked`, `text-field`, `unmask-toggle` |
| `trust_eval_ios` | ios | observe | NETWORK-04, NETWORK-06 | `accept-all`, `custom-anchor`, `trust-eval` |
| `virtual_device_ios` | ios | observe | RESILIENCE-04 | `vd-check`, `vd-check-attest`, `vd-check-bt`, `vd-check-camera`, `vd-check-env`, `vd-check-file`, `vd-check-gpu`, `vd-check-nfc`, `vd-check-sysctl` |
| `webview_bridge_ios` | ios | observe | PLATFORM-08 | `bridge`, `custom-world`, `page-world`, `user-script` |
| `webview_debug_ios` | ios | observe | RESILIENCE-16 | `debug-enabled`, `unsupported` |
| `webview_file_access_ios` | ios | observe | PLATFORM-09, PLATFORM-10 | `broad-read-access`, `deeplink-derived`, `file-load`, `file-url-relaxed`, `js-on`, `uiwebview`, `universal-relaxed` |


존재 확인 행(탐지·검사 로직의 관측을 `양호` 쪽의 보조 근거로 남기는 행)이 세는 호출은 앱 자신의 코드나 알려진 탐지 라이브러리가 부른 것뿐이다(`screen_lock_ios` 는 앱 실행 파일에서 온 호출만 세고, 앱에 포함된 프레임워크의 호출은 제3자 SDK 와 구분되지 않으므로 세지 않음). 크래시 수집·분석 SDK, 시스템 라이브러리, 호출자를 알 수 없는
호출과 일반 용도로도 쓰이는 API 는 `undetermined` 로 남는다:

| 스크립트 (항목) | 보조 근거로 세는 관측 | `undetermined` 로 남는 관측 |
|---|---|---|
| `root_detection_android` (RESILIENCE-01) | su·busybox·magisk 실행, `mount … remount`, 루팅 속성 조회, su 경로 확인, 예전 형식의 루팅 앱 설치 경로(`/data/app/<패키지>-1/base.apk`) 확인, 루팅 관리 앱 조회 | 설치 앱 목록 조회, `ro.build.type`, Android 7.1 이하에서의 예전 형식 설치 경로 확인 |
| `jailbreak_detection_ios` (RESILIENCE-02) | DTTJailbreakDetection·IOSSecuritySuite 의 판정, 이름 있는 앱 함수의 탈옥 경로·URL 스킴 등 검사 | 심볼이 지워진 호출자의 검사(증적 `caller=unidentified`), 임시 경로 쓰기, dyld 이미지 목록 조회 |
| `debugger_detection_android` (RESILIENCE-18) | `isDebuggerConnected`, `ptrace`, `prctl(PR_SET_DUMPABLE, 0)`, `wchan`, TracerPid 줄까지만 읽고 닫는 상태 파일 조회 | `/proc` 상태 파일 열기, `fork`, `threadCpuTimeNanos`, `FLAG_DEBUGGABLE` |
| `debugger_detection_ios` (RESILIENCE-18) | 앱 모듈의 `ptrace`, 이름 있는 앱 함수의 `sysctl` P_TRACED 조회 | `getppid`, `isatty`, 예외 포트, `ptrace` 외 `dlsym` |
| `emulator_detection_android` (RESILIENCE-04) | qemu 속성·에뮬레이터 경로 확인, 에뮬레이터 패키지 조회 | 전화 정보, 일련번호·모뎀 버전, GL 문자열, 설치 앱 목록, `ro.hardware`, `/proc/cpuinfo`, `/proc/tty/drivers` |
| `virtual_device_ios` (RESILIENCE-04) | 이름 있는 앱 함수의 가상 기기 경로 검사 | 심볼이 지워진 호출자의 경로 검사, `SIMULATOR_*` 환경 변수, 모델 값, NFC·App Attest 지원 여부, GPU·Bluetooth·카메라 등 묶음 조회 |
| `screen_lock_android`·`screen_lock_ios` (CRYPTO-13) | `isDeviceSecure`·`isKeyguardSecure`, `DEVICE_CREDENTIAL` 을 포함한 `canAuthenticate`, 패스코드 포함 LAContext 정책, `WhenPasscodeSetThisDeviceOnly` 기록 | 생체 전용 확인, 지문 등록 여부, `isKeyguardLocked`·`isDeviceLocked`, 생체·워치 전용 LAContext 정책, 시스템·SDK·앱에 포함된 프레임워크가 부른 LAContext 조회와 Keychain 기록 |

심볼을 지운 iOS 배포 빌드에서는 앱 자신의 탐지 로직도 `undetermined` 로 남을 수 있다. 이때는 증적의 호출 위치를 바이너리 분석으로 확인해 앱 코드의 검사인지 점검자가 판단한다.
스토어 이동(CODE-04)과 보호 등급을 알 수 없는 Keychain 호출도 `undetermined` 다. 근거가 되는 호출을 관측해도 탐지 뒤의 대응과 우회 가능성은 항목 `howto` 의 수동 절차로 확인한다.

## 18. 운용 주의 사항

- `strictmode_android` 는 정책을 직접 바꾼 코드로 호출을 구분한다. Android 프레임워크(`LoadedApk`·`QueuedWork` 등)와 시스템 WebView 는 모든 앱의
  프로세스에서 StrictMode 정책을 잠시 바꾸므로 집계에서 제외하고, 처음 제외할 때 로그를 한 번 남긴다. Firebase·Google Play 서비스·AndroidX 의 호출은
  운영 빌드에서도 일어나므로 `strictmode-lib` 로 증적만 남기고 판정에 쓰지 않는다. 그 밖의 호출 가운데 보고를 켜는 호출(`penalty*`, `detectAll`, `enableDefaults`)은 앱 코드의 호출(`strictmode`, 취약)이고, 정책을
  바꾸거나 `detect*` 하나만 부른 호출은 `strictmode-policy`(확인필요)이다. 검사를 끄는 `permitAll` 과 이전 정책의 복원도 같은 호출을 쓰기 때문이다.
- spawn 모드가 필요한 관측: `strictmode_android`(RESILIENCE-13)·`webview_debug_android`(RESILIENCE-16)은 `Application.onCreate` 구간을 보아야 하므로 attach 모드에서는
  경고와 부분 관측 보고를 남기고, 호출이 관측되지 않은 행은 `확인필요` 로 남는다. iOS 의 `deeplink_ios`(콜드 스타트 딥링크)·`background_snapshot_ios`·`trust_eval_ios`·`webview_bridge_ios`·`webview_file_access_ios`
  는 `xr.stage === "early"` 일 때 앱 클래스를 동기 검사한다. 해당 항목을 확정하려면 `xraygun hooks restart --mode spawn`(부착 전이면 `hooks attach --mode spawn`, 또는 `hooks.mode: spawn`)으로 한 번 더 세션을 돌린다.
- iOS 사각지대: Swift 전용 API(CryptoKit, Swift 전용 SDK 파사드, Swift `Data ==` 로 수행하는 도메인 상태 비교), 인라인 `svc 0x80` 시스템 콜, 서드파티 TLS 스택,
  포커스된 적 없는 텍스트 필드 값은 ObjC 런타임 훅에 잡히지 않는다. `webview_debug_ios` 는 iOS 16.4 미만에서 `unsupported` 로 끝난다. `trust_eval_ios` 는 부착 뒤 첫
  인증 챌린지를 놓칠 수 있다 (completion 블록을 처음 볼 때 훅).
- 앱에 포함된 구현의 사각지대: 훅이 볼 수 없는 구현을 찾으면 스크립트가 부분 관측으로 보고하고 해당 행의 미관측은 `확인필요` 가 된다. `storage_writes_android`·`storage_writes_ios` 는
  SQLCipher·자체 포함 SQLite·MMKV·WCDB·LevelDB 등의 저장 엔진, `crypto_params_android`·`crypto_params_ios` 는 OpenSSL·BoringSSL·libsodium·mbedTLS·Flutter 등(iOS 는 CryptoKit 포함),
  `network_apis_android` 는 JVM 밖의 네트워크 스택을 찾는다. 파일 이름과 심볼로 찾으므로 이름을 바꿔 정적으로 링크한 구현은 드러나지 않을 수 있다.
- 파라미터 덮어쓰기: `hooks.params.<이름>.<키>` (xraygun.yaml) 또는 스펙 `args` 로 머리말 `params` 를 바꾼다. 같은 키는 스펙 `args` 가 우선하며, 내장 체크리스트 스펙은
  `args` 를 지정하지 않으므로 `hooks.params` 가 그대로 적용된다. 내장 스크립트의 대표 키: `clipboard_android.poll_seconds`,
  `pasteboard_ios.poll_seconds`, `text_fields_*`/`accessibility_android`/`storage_writes_ios`/`backup_eligible_ios` 의 `sensitive_hints`, `accessibility_android.dump_delay_ms`,
  `sdk_data_*` 의 `sdk_methods`, `sdk_data_*`·`storage_writes_*`·`external_storage_android`·`backup_eligible_ios`·`logging_*` 의 `pii_markers`, `trust_eval_android` 의 `proxy_ca_subject`·`empty_issuers_as_accept_all`, 공통 `rate`·`backtrace_frames`.
  각 스크립트의 머리말 `params` 줄이 문서화된 기본값이다.
- 입력 필드의 판단 시점: `text_fields_android` 는 필드가 화면에 붙은 뒤 1.5초에 입력 유형과 표시 변환을 다시 읽어 판단한다. `android:inputType` 이 없는 필드는 `setInputType` 을
  거치지 않고, 가림을 나중에 설정하는 코드도 많기 때문이다. 비밀 추정 필드가 그때도 가려져 있지 않으면 `unmasked`, 표시 변환으로만 가려져 있으면 `cache-eligible`(키보드 캐시 확인
  대상)이다. `setInputType`·`setHint` 시점의 이벤트에는 `unmasked` 를 붙이지 않으므로 화면에 붙지 않은 필드는 `확인필요` 로 남는다. 앱이 직접 만든 변환은 가림 여부를 알 수 없어
  `input-type` 만 남긴다. 비밀번호 필드를 일반 유형으로 바꾼 호출은 필드가 화면에 붙고 0.5초가 지난 뒤이면 표시 전환(`unmasked-toggle`), 그 전이면 가림을 없앤 것으로 보고 위와 같이
  판단한다. 다른 값(메일·이름·검색·우편번호·비밀번호 힌트)을 가리키는 필드는 비밀 추정 필드로 보지 않는다. 낱말이 여럿이면 마지막 낱말이 필드의 값이고(`email_password` 는 비밀번호,
  "비밀번호 재설정 메일 주소" 는 메일 주소) 화면 문구를 id 보다 먼저 본다. 메일·URL·우편 주소 입력 유형은 화면 문구가 비밀 값을 가리키지 않을 때만 다른 값의 근거다. 이 이름 규칙은
  `text_fields_ios`·`accessibility_android` 도 함께 쓴다. 인증번호(OTP) 필드는 잠깐만 쓰이고 화면에 보이는 것이 보통이므로 `one-time-code`, 계좌번호나 주민등록번호 앞자리만 묻는 필드는 `personal-field` 이며
  둘 다 `확인필요` 이다. 문구가 비밀번호를 함께 가리키면(OTP 비밀번호) 비밀 추정 필드로 본다. `text_fields_ios` 는 가려져 있던 필드가 뒤에 가려지지 않은 채 보이면 사용자가 표시를 켠 것으로 보아 `unmask-toggle`(확인필요)을 붙인다.
- 상한의 구분: 평문 요청·소켓(`network_apis_*`), 앱 코드가 있는 난수 호출(`crypto_params_android`), 암시적 Intent(`implicit_intents_android`)는 같은 API 의 일반 호출과 초당
  상한을 따로 쓴다. 연결을 열지 않고 `http://` 주소로 `java.net.URL` 객체만 만든 호출도 상한이 따로 있으며, 요청 여부를 알 수 없어 `cleartext` 없이 `url` 태그만 붙고 NETWORK-01 에서
  `확인필요` 가 된다. 그 주소의 호스트·포트에 TLS 없이 접속한 `java.net.Socket.connect` 가 뒤따르면 그 접속에 `cleartext` 를 붙인다(클래스 이름이 바뀐 OkHttp 는 이 두 호출만 보임). 난수 호출의 호출자는 API 별로 초당 10건까지 확인한다. `debugger_detection_android` 는 프레임워크도 자주 부르는 `getApplicationInfo`·`threadCpuTimeNanos` 의 호출자를 API 별로 초당 25건까지만 확인하고,
  확인하지 못한 호출은 폐기로 세지 않고 progress 메시지의 `호출자 미확인: … N건` 으로 `<스크립트>.jsonl` 과 항목 증적 줄에 남긴다.
- SQL 문의 짝짓기: `storage_writes_android`·`logging_android`·`logging_ios` 는 INSERT·REPLACE 문마다 앞 8192자에서(글의 앞 65536자까지) 열 목록과 VALUES 의 리터럴을 짝지어 비밀 열에 적힌 평문 값을 찾는다
  (주석, 따옴표로 묶은 이름, 스키마·별칭, 여러 행 포함). `storage_writes_android` 는 UPDATE 문의 SET 부분도 같은 방식으로 읽는다. 열 목록이 없는 문장, `INSERT … SELECT`, 바인드 값(`?`, `:name`)은
  짝지을 값이 없어 태그를 붙이지 않는다. 읽은 부분이 행의 중간에서 끝나면 쉼표로 끝난 값까지만 판단하고, Android 의 두 스크립트는 `SQL 리터럴을 확인하지 않은 뒷부분 N자` 를 인자에 적는다.
  `logging_ios` 는 한 줄의 앞 16384자만 읽고 읽지 않은 길이를 인자에 적는다. 마스킹 방식에서는 짝짓기와 무관하게 저장·삭제 문장의 리터럴을 모두 가린다.
- 로그의 비밀 열: `logging_android`·`logging_ios` 는 INSERT·REPLACE 문의 열 이름과 값, `이름=값`·`"이름": "값"` 으로 적은 글, 태그가 비밀값의 이름인 `Log.d("password", 값)` 을 `adb.logcat_sensitive` 와 같은 규칙으로 판단한다(범위는 docs/SPEC.md 5절의 표). 규칙은 Python 과 JavaScript 에 따로 있으며 `tests/fixtures/sql_secrets.yaml` 의 같은 자료로 비교한다. 이름에 `encrypted`·`enc`·`hash`·`암호화` 가 있어도 `enc_pin=123456` 처럼 읽을 수 있는 값이면 `sensitive` 를 붙이고, 비밀번호·PIN·번호의 암호문과 해시, `E1001`·`step1` 처럼 코드나 상태의 이름일 수 있는 짧은 값은 태그 없이 까닭만 적는다(`tests/test_log_sealed_names.py`).
- 암호 호출의 호출자: `crypto_params_android` 는 플랫폼 코드나 알려진 라이브러리가 부른 약한 암호에서만 `ecb`·`ecb-default`·`broken-alg` 태그를 뺀다(CRYPTO-01 `확인필요`). 앱 패키지 밖의 모르는 코드는 앱이 실제로 실행한 것이므로 태그를 남겨 `취약` 이며,
  실행 여부를 알 수 없는 코드 검색(`source.grep`)이 같은 코드를 `확인필요` 로 두는 것과 일부러 다르다. AES/ECB/NoPadding 은 CMAC 처럼 블록 하나만 처리하는 구현도 쓰고 넣은 블록 수가 후킹에 보이지 않으므로, 앱의 코드가 불러도 태그를 남기지 않고 까닭을 적는다.
- 같은 값에는 같은 답: 저장(`storage_writes_*`, `external_storage_android`, `backup_eligible_ios`)과 로그(`logging_*`) 스크립트는 파일·DB·로그 점검과 같은 규칙으로 값을 판단한다(docs/SPEC.md 5절의 `값의 판정`, `tests/test_value_parity.py` 가 비교하고 답이 달라도 되는 값과 까닭을 적음).
  쓰임을 적지 않은 토큰과 세션 값(`token`, `session_id`), 누구의 것인지 모르는 휴대폰번호, 카드 이름 없이 붙여 적은 16자리, 공개용 키(Google API 키, Mapbox 의 pk. 토큰, role 이 anon 인 JWT)는 태그 없이 까닭만 인자에 적어 `확인필요` 로 남긴다.
- 평문으로 보지 않는 값: 저장·로그·클립보드·알림·SDK 스크립트는 값의 판단을 프리루드의 `xr.value` 하나로 하며, 규칙은 기기 파일의 점검과 같다([판정 기준](guide/ko/verdicts.md#값의-판정), `tests/test_fp_hooks.py` 가 이름과 값의 표로 Python 과 비교).
  비밀값의 이름이어도 암호문·해시·일부를 가린 값·상태나 안내 문구는 `sensitive`·`plaintext-sensitive` 를 붙이지 않고 인자 끝에 까닭(`암호문 추정, 암호화 여부와 키 보관 위치 확인` 등)을 적으며, 행은 `확인필요` 로 남는다.
  이름으로 뜻을 알 수 없는 주민등록번호·카드번호 모양의 번호도 같다. `encrypted_pin` 에 넣은 `123456` 처럼 읽을 수 있는 값은 태그를 붙인다. 마스킹 사용 시에는 태그가 없는 암호문·해시·번호도 가린다.
  FCM 등 푸시 토큰, CSRF 토큰, 목록 커서, 쿠키의 속성과 방문 통계·부하 분산·봇 차단 쿠키는 자격증명으로 보지 않는다.
- 읽는 양의 상한: `storage_writes_android` 는 문자열 집합을 원소 256개 또는 65536자까지 읽어 원소마다 판단하고 64개까지 표시하며, 표시하지 않은 수(`외 N개`)와 판단하지 않은 수를 인자에
  적는다. 집합의 키는 복수형(`cookies`, `access_tokens`)도 비밀 이름으로 보되 토큰·쿠키는 문자와 숫자가 섞인 16자 이상의 값만 민감으로 표시한다(`storage_writes_ios` 의 배열도 같다). `accessibility_android` 는 화면의 뷰가 `max_views` 보다 많으면 요약 인자에 `truncated=true` 를 적는다.
- 등록 클래스: Android 내장 스크립트는 UI 스레드 작업을 `Java.registerClass` 로 만든 Runnable(`com.xraygun.hooks.WebViewSettingsRunnable`,
  `com.xraygun.hooks.A11yWalkRunnable`, `com.xraygun.hooks.FieldCheckRunnable`)을 `Handler.post` 로 실행한다. 앱이 클래스 목록을 검사하면 이 이름이 보일 수 있다.
  대기열에 남은 Runnable 이 스크립트가 내려간 뒤 실행되면 앱이 종료되므로(Android 15 실기기 확인) `xr.onRelease` 에서 `handler.removeCallbacksAndMessages(null)` 로
  제거한다. custom 스크립트도 같은 방식을 쓰면 이 정리를 등록한다.
- 시뮬레이션(`--demo`)의 구문 검사: `DemoFridaDriver` 는 QuickJS 가 아니라 따옴표를 인식하는 괄호 균형 검사기로 스크립트를 받아들인다. 정규식 리터럴 안에 따옴표·중괄호·
  `//`·`/*` 를 두면 데모에서만 거부될 수 있으므로 내장 스크립트는 `\x22`·`\x7b` 같은 16진 이스케이프를 쓴다. 실기기 경로(`compile_script`)에는 이 제약이 없다.
- 타 스크립트 호환: Frida CodeShare·objection 조각은 머리말 없이 넣어도 되나, 반환값을 바꾸거나 보호 기능을 비활성화하는 조각은 `mode: technique` 로 선언해 판정 보류
  대상(5절)으로 둔다. `send({…})` 원문은 `raw` 태그 증적으로 남는다. 머리말 `items` 가 없는 조각은 어느 항목에도 연결되지 않아 판정에 쓰이지 않고, 항목에 연결하면
  태그 규칙에 없는 이벤트로 그 행의 `other_status` 를 따른다. 존재 확인 행(`other_status: pass`)에서는 `양호` 로 세므로 연결하기 전에 `xr.evidence` 와 태그로 고쳐 쓴다.
- 기기 안전: 핫 패스(`File.$init`, `write`, `SecItemCopyMatching` 등)에는 `xr.ratelimit` 를, UI 스레드가 필요한 작업에는 `Handler.post`/`ObjC.schedule(ObjC.mainQueue, …)` 를 쓴다.
  부착 직후 세션이 종료되면 `startup_terminated` 신호로 관측이 없는 `hook.observe` 행이 `확인필요` 가 되고(`hook.probe` 는 보조 근거, 크래시 종료면 `확인필요`) 크래시 보고는 `crash_<ts>.txt` 에 남는다. 앱 재기동 루프는 없다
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
| `frida 패키지 미설치 → x-raygun 폴더에서 pip install -e '.[hooks]' (frida 17.x, 기기 frida-server 와 동일 버전)` (오류) | 호스트에 `frida` 없음 | x-raygun 폴더에서 `pip install -e '.[hooks]'` (frida-tools 는 선택, `websockets<14` 고정에 주의) |
| `기기 미검출 ({id}) → adb devices / idevice_id -l 로 연결 확인, hooks.device_timeout 조정` (분리됨, 백오프) | USB 미연결, 시리얼·UDID 오류, adb 서버·usbmuxd 미동작 | `adb devices` / `idevice_id -l` 확인, `target.device` 수정, Windows 는 Apple Mobile Device Support 서비스 확인 |
| `frida-server 연결 실패 → 기기에서 frida-server(root) 실행 상태·버전 확인 (기본 tcp:27042, 원격: hooks.remote 확인)` + `frida-server 실행 후 자동 재접속 (30초 주기, 즉시 재시도: xraygun hooks attach)` (분리됨, 30초 주기 자동 재접속; 설계 결정 B65) | frida-server 미실행 | 기기에서 `su -c /data/local/tmp/frida-server &` (Android) 또는 Frida 패키지 데몬 (iOS). 서버를 띄우면 다음 30초 폴링에서 자동으로 부착되고 재부착 시도 횟수는 소비하지 않는다 (즉시: `xraygun hooks attach`); `xraygun doctor` 의 `frida-server (기기)` 행. `hooks.reconnect: false` 면 폴링 없이 `자동 재접속 비활성 (hooks.reconnect: false) → frida-server 실행 후 xraygun hooks attach 로 수동 재시도` (분리됨 유지) |
| `frida-server 프로토콜 불일치 → 호스트 frida {host} 와 동일 버전의 frida-server 설치 필요` (오류) | 메이저 버전 불일치 | 기기 frida-server 를 호스트 `frida.__version__` 과 같은 릴리스로 교체 |
| `frida-server 버전 차이: 호스트 {host}, 기기 {server} → 동일 버전 권고` (경고, `version_match: false`) | 마이너·패치 버전 차이 | 가능하면 동일 버전으로 맞춘다. `hooks.version_policy: strict` 면 오류로 승격 |
| `비탈옥/비루팅 상태(access=jailed) 또는 frida-server 미응답 → …` (분리됨, 30초 주기 자동 재접속) | 루팅·탈옥 없음 또는 서버 미응답 | 점검 기기 조건 확인 (루팅·탈옥 기기에서 frida-server 를 띄우면 자동 재접속). Gadget 재패키징은 범위 밖 |
| `대상 플랫폼 불일치: 기기 OS {os} ≠ target.platform {platform}` (오류) | 설정 오류 | `target.platform`·`target.device` 수정 |
| `대상 앱 미실행 ({package}) → 기기에서 앱 실행 후 자동 부착 (3초 주기 재확인)` (앱 대기) | 앱이 아직 실행되지 않음 | 정상 상태. 앱을 실행하면 3초 안에 부착을 시작하고 스크립트 적용이 끝나면 `부착됨` (`hooks.wait_for_app: false` 면 `attach_timeout` 뒤 백오프) |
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
| `frida 연결 끊김 (reason=…) → USB 연결·frida-server 상태 확인 후 자동 재접속 {n}/{max}` (분리됨) | USB·서버 단절, 부착하는 동안 앱 종료 | 자동 재부착 대기. `재부착 {max}회 실패 → 수동 재시작 필요 (xraygun hooks attach)` 면 수동 부착 |
| `부착 시간 초과 ({timeout}초) → 기기 화면을 켜고 앱을 화면에 띄운 뒤 재시도, frida-server 상태 확인`, `앱 프로세스 무응답 → …` (분리됨) | 화면이 꺼져 Android 가 앱을 동결했거나 frida-server 무응답 | 기기 화면을 켜고 앱을 전면에 띄운다. 계속되면 frida-server 재실행 |
| `앱이 응답하지 않음 (화면 밖의 앱은 운영체제가 멈춤) → 기기 화면을 켜고 앱을 화면에 띄우면 이어서 적용` (부착됨, 진단) | 부착한 뒤 화면이 꺼지거나 앱이 화면 밖으로 나가 스크립트 적용 요청이 25초 뒤 시간 초과로 끝남 | 앱을 전면에 띄운다. 적용하지 못한 스크립트는 오류가 아니라 `대기` 로 남고, 10초마다 하나만 다시 시도하다가 앱이 응답하면 나머지를 이어서 적용한다 (`앱 응답 확인 → 대기하던 스크립트 {n}개 적용`). 재시작은 필요 없음 |
| `대상 프로세스 종료 (reason={reason}) → 런타임 보호(RASP) 또는 크래시 가능성, 증적 저장 완료 ({file})` | 앱 종료 | `crash_<ts>.txt` 검토. 부착 직후면 RESILIENCE-10/19 관점에서 평가, 우회 스크립트(technique)는 점검자 판단으로 |
| `훅 스크립트 구문 오류 {file}:{line} → {message}` (스크립트 오류) | QuickJS 구문 오류 | `xraygun hooks lint` 로 줄 번호 확인 후 수정 |
| `스크립트 로드 시간 초과 ({timeout}초): {name} → 초기화 코드의 동기 대기(enumerateLoadedClasses, recv().wait) 확인` | 초기화에서 블로킹 | 동기 열거·대기 제거, 머리말 `timeout` 또는 `hooks.script_timeout` 조정 |
| `ReferenceError: 'Java' is not defined` | 브리지 미로드 | `bridges: none` 이면 자동으로 `lazy` 재적용. 아니면 `hooks.bridges`·머리말 `bridges` 확인 |
| `로드된 스크립트 없음 → xraygun hooks lint 로 구문 확인` (부착됨, 진단) | 모든 스크립트 적용 실패 | lint 결과 수정, `hooks.disabled`·플랫폼 접미사 확인 |
| `관측 스크립트는 마지막에 적용한 것만 해제할 수 있음 → 다시 적용은 xraygun hooks restart, 빼려면 hooks.disabled 에 적고 서버 재시작` (409) | 공유 훅 대상 규칙 (5절) | `xraygun hooks restart` 후 원하는 구성으로 재적용 |
| `후킹 세션 미부착(…) → 부착 후 재평가` (항목 미점검) | 세션 없음 | 부착 대기 또는 `xraygun hooks attach`; 대시보드 후킹 탭의 `연결`, TUI `a` |
| `관찰 {s}초, 앱 이벤트 {n}건 → 세션 지속 후 재평가` (확인필요) | 끊기지 않고 관측한 구간(`{s}`)이 짧거나 앱 이벤트 없음 | 앱을 종료하지 않고 기능(로그인·결제 등)을 수행하며 한 번의 부착에서 `min_session_seconds` 가 지나기를 기다린다. 재부착·서버 재시작 뒤에는 다시 잰다 |
| `관찰 스크립트 미적용({names} 대기) → 적용 후 재평가` (확인필요) | 세션 분리, 적용 진행 중, 앱이 화면 밖에서 멈춤, 수동 해제 | 부착·적용이 끝난 뒤 재평가. 해제한 스크립트는 `xraygun hooks load NAME` |
| `관찰 스크립트 훅 미적용({script}: {detail}) → …` (확인필요) | 대상 API 가 없거나 훅을 하나도 걸지 못함, `xr.progress` 의 `hooked` 가 0 | 스크립트 로그(`<이름>.log`) 확인. 사용자 스크립트는 실제 훅 개수를 보고하도록 수정 |
| `관찰 스크립트 부분 관측({script}: {detail}) → …` (확인필요) | attach 모드의 초기화 구간, 앱에 포함된 라이브러리, 걸리지 않은 필수 훅 | `detail` 이 초기화 구간이면 `xraygun hooks restart --mode spawn`, 그 밖에는 표시된 구현을 `howto` 의 수동 절차로 점검 |
| `관찰 스크립트 적용 결과 미수신({names}) → …` (확인필요) | 스크립트가 `xr.progress("hooked", …)` 를 보내지 않음 | 훅을 모두 건 뒤 `xr.progress` 를 보내도록 수정하고 다시 적용 |
| `앱 프로세스 반복 종료 {n}회(최장 연속 관측 {s}초) → …` (확인필요) | 앱이 기준 시간 전에 2회 이상 종료됨 | `terminations` 와 `crash_<ts>.txt` 로 원인 확인. 이후 한 번의 부착으로 기준 시간을 넘기면 해소된다 |
| `프로브 적용 직후 크래시 종료(…) → …`, `프로브 없이도 부착 뒤 {s}초에 종료 {n}회 → …` (RESILIENCE-10 확인필요) | 종료가 방어 대응인지 훅 충돌·앱 결함인지 구분되지 않음 | 크래시 보고 확인. 종료 원인을 해결한 뒤 `xraygun hooks restart` 로 새 세션에서 프로브 재적용 |
| `우회 스크립트 {names} 적용 중 → 판정 보류, 해제 후 재평가` | technique 스크립트 적용 중 | `xraygun hooks unload NAME` 뒤 재평가 |
| `기기·호스트 시각 차이 {s}초 → 귀속 창 보정 적용` (경고) | 기기 시계 오차 | 보정은 자동. 큰 차이면 기기 시각 동기화 |
| `스크립트 변경 감지: {name} → xraygun hooks load {name} 또는 xraygun hooks restart 로 적용` | 파일 수정 | 재적용 또는 재시작 (자동 재적용 없음) |
| `구문 검사 생략 (frida.attach(0) 불가: {reason}) → 정규식 검사만 수행` | frida 미설치 또는 시스템 세션 불가 | lint 는 정규식 검사만 수행. 실제 구문 오류는 적용 시 `훅 스크립트 구문 오류` 로 드러난다 |
| `원격 frida-server 주소 사용 중 → hooks.remote 확인` / `지원하지 않는 세션 옵션 → hooks 설정 키 확인` | 설정 오류 | `hooks.remote`·`hooks.runtime` 등 확인 |

## 20. 실기기 수용 점검 절차

이 저장소의 자동 테스트는 기기 없이(가짜 드라이버·시뮬레이션) 실행되므로 다음 절차를 점검자의 기기에서 1회 수행해 실기기 경로를 확인한다. 결과가 다르면 그 출력을
시뮬레이션 백엔드와 테스트 픽스처에 추가해 회귀 테스트로 고정한다 ([구조와 개발](guide/ko/development.md)).

1. 루팅 Android 기기에 호스트 `frida` 와 같은 버전의 frida-server(`frida-server-<버전>-android-<abi>.xz`)를 `/data/local/tmp` 에 push 하고 `su` 로 실행.
   `xraygun doctor -p xraygun.yaml` 의 `frida` · `브리지 번들` · `frida-server (기기)` · `후킹 스크립트` 행이 모두 정상.
2. 앱을 실행하기 전에 `xraygun serve -p xraygun.yaml` 을 시작해 상태가 `앱 대기` 인지 확인하고, 앱을 실행하면 3초 안에 `앱 프로세스 탐지: pid {pid} → 부착 시작` 로그와
   함께 `연결 중` 으로 바뀌고 스크립트 적용이 끝나면 `부착됨` 이 되는지 확인 (attach 순서 독립성). `부착됨` 까지의 시간은 적용하는 스크립트 수에 비례한다(Android 15 실기기에서 30개에 약 11초).
3. 알려진 앱에 부착해 `crypto_params_android` 이벤트가 후킹 탭·`xraygun hooks events --follow` 에 보이는지 확인.
4. `xraygun serve` 를 재시작해 복원 세션 줄(`복원 세션 {old} 포함`)과 함께 관측 이벤트에 따른 판정이 유지되는지 확인. 이벤트가 없던 행과 `pass_tags` 관측만 있는 행은 `확인필요` 로 돌아갔다가 스크립트가 적용되면
   다시 평가된다(이벤트가 없던 행은 연속 관측이 `min_session_seconds` 를 넘은 뒤).
5. 같은 Java 메서드(`Cipher.getInstance`)를 후킹하는 custom 스크립트 두 개를 적용해 둘 다 이벤트를 남기는지, 먼저 적용한 것을 해제하면 `공유 훅 유지: …` 로그와 함께
   두 번째 훅이 계속 동작하는지, 둘 다 해제하고 도구를 끝낸 뒤에도 앱이 종료되지 않는지 확인. Android 15 실기기에서 앞 스크립트만 내리면 뒤 훅이 끊기고 앱이 종료됨을
   확인했으므로 공유 훅 대상 규칙(5절)은 완화하지 않는다.
6. `xraygun proxy set --usb 8080` → `xraygun ca check` → `xraygun ca push` 후 설정 앱에서 `Download/mitmproxy-ca.cer` 로 사용자 저장소 설치 → `ca check` 로 `user` 확인.
7. `ca_trust` 단계(none → user → system)마다 캡처 세션을 하나씩 돌려 NETWORK-04/05/06 이 마지막 단계 뒤에도 각자의 판정을 유지하는지 확인.
8. `xraygun proxy status` 의 `기기·호스트 시각 차이` 값(`adb shell date +%s`)과 후킹 상태의 `skew_ms` 가 합리적인지 확인.
9. HAR 파일 하나를 `xraygun flows import` 로 가져와 호스트 인벤토리와 항목 판정에 반영되는지 확인.
10. iOS 탈옥 기기: `build.frida.re` 의 Frida 패키지 설치 후 1–4 를 반복하고, `xraygun proxy guide --ios` 절차로 프록시·CA 를 설정한 뒤
    `xraygun flows session start --ca-trust system` 으로 기록.

## 21. 앱 파일·메모리 덤프 (xraygun dump)

앱이 저장하거나 메모리에 올린 내용을 PC 로 가져오는 명령. 체크리스트 판정과 별개로 실행하며 `hooks.enabled` 설정과 무관하다. 화면에서는 두 가지로 나눈다.

- 전체 덤프: 앱 데이터 폴더(`files`)를 그대로 복사한다. Android 에서는 Frida 가 필요 없다.
- 프리다 덤프: 실행 중인 앱에서 메모리(`memory`), DEX(`dex`), 네이티브 모듈(`module`), Keychain(`keychain`)을 꺼낸다. Frida 가 필요하다.

`xraygun dump` 만 실행하면 대상 플랫폼에서 쓸 수 있는 종류와 종류별 최근 결과를 보여 준다. 증적 폴더만 읽으므로 기기와 서버가 없어도 된다.
`xraygun serve` 가 같은 앱에 부착된 상태에서도 쓸 수 있고, 훅을 걸지 않으므로 끝난 뒤 앱에 남는 것이 없다.

| 명령 | 대상 | 전제 | 내용 |
|---|---|---|---|
| `xraygun dump files` | Android | 루팅(su) 또는 debuggable 앱 | `/data/data/<패키지>` 와 기기 보호 저장소 `/data/user_de/<사용자>/<패키지>` 전체. `--external` 은 외부 저장소의 앱 디렉터리(`Android/data`, `media`, `obb`)까지 |
| `xraygun dump files` | iOS | Frida, 앱 실행 | 앱 컨테이너와 App Group 컨테이너. 파일별 보호 클래스를 목록에 기록 |
| `xraygun dump memory --search TEXT` | 양쪽 | Frida, 앱 실행 | 읽을 수 있는 메모리 전체에서 문자열(UTF-8·UTF-16) 검색. `--hex '30 82 ?? ?? 30'` 은 바이트 패턴, `--markers` 는 `traffic.pii_markers` 와 `xraygun values` 로 등록한 값 |
| `xraygun dump memory --save` | 양쪽 | Frida, 앱 실행 | 쓰기 가능한 메모리(힙·스택·익명 구역)를 파일로 저장하고 민감 패턴 검색. `--all` 은 파일 매핑 포함 |
| `xraygun dump dex` | Android | Frida, 앱 실행 | 메모리에 적재된 DEX. 패킹된 앱의 해제본 확인용. `--deep` 은 매직과 헤더를 지운 DEX 까지 내부 목록(map_list)으로 찾아 헤더 복구, `--all` 은 운영체제 DEX 포함 |
| `xraygun dump module [NAME ...]` | 양쪽 | Frida, 앱 실행 | 적재된 네이티브 모듈. `NAME` 은 이름 또는 글롭(여러 개 가능), 생략하면 앱이 배포한 모듈 전체. `--all` 은 운영체제 모듈 포함. Android 는 메모리 이미지, iOS 는 FairPlay 암호화 구간을 복호화본으로 바꾼 Mach-O |
| `xraygun dump keychain` | iOS | Frida, 앱 실행 | 앱이 접근할 수 있는 Keychain 항목. 화면과 `keychain.json` 모두 원본 값 |

대시보드와 TUI 의 `덤프` 탭에서도 실행한다. 종류를 고르고 옵션을 정한 뒤 `덤프 시작`(TUI 는 `d`)을 누른다. 진행 기록이 이어서 나오고, 끝나면 찾은 값, 저장한 파일과 SHA-256,
가져오지 못한 것과 이유, 다음에 할 일이 표시된다. 지난 덤프도 종류별로 다시 열 수 있고, 화면에서 고른 옵션과 같은 `xraygun dump` 명령을 복사할 수 있다. 한 번에 하나만 실행하며
`중단`(TUI 는 `d`)을 누르면 그때까지 저장한 파일을 남긴다. 대시보드에는 인증이 없으므로 대상 앱의 프로세스만 고를 수 있고, 덤프한 파일의 내용은 보내지 않고 저장 위치만 보여 준다.
시뮬레이션에서는 실행할 수 없다.

공통 옵션: `-p FILE`, `--process NAME|PID`(기본 `target.extra.process`, 없으면 앱의 메인 프로세스), `--max-mb N`(저장 합계 상한, 기본 `files` 2048, `keychain` 64,
나머지 1024), `--full`(찾은 값과 저장한 파일을 줄이지 않고 표시), `--json`.

- 저장 위치: `evidence_dir/dump/<시각>_<종류>/`. `manifest.json` 에 파일별 기기 경로·크기·SHA-256 과 저장하지 못한 대상의 사유(`skipped`), 중단 사유(`error`)를 남긴다.
  `미수집`(대시보드는 `가져오지 못한 것`)이 표시되면 덤프에 없는 내용이 있다는 뜻이므로 이유를 확인한다. 앱이 종료되거나 연결이 끊기면 그때까지 저장한 파일과 사유를 남기고 종료 코드 1.
- 저장소 탭과의 관계: Android 는 연결한 기기에서 값을 읽고, 기기가 없으면 가장 최근의 앱 데이터 폴더 덤프를 표로 보여 준다. iOS 는 등록한 SSH 계정으로 기기의 파일을 읽는다. 계정이 없거나 접속할 수 없으면 앱 데이터 폴더 덤프를, Keychain 은 Keychain 덤프를 읽으므로 먼저 덤프한 뒤
  저장소 탭(명령줄은 `xraygun store`)을 연다.
- 여러 프로세스를 쓰는 앱(`패키지:push` 등)은 한 번에 한 프로세스만 덤프한다. 실행 중인 다른 프로세스는 `skipped` 의 `process/…` 에 남으므로 `--process` 로 이어서 실행한다.
  업무 프로필이나 보안 폴더에도 설치된 앱은 `target.extra.user` 와 부착한 프로세스의 사용자가 다르면 실패한다.
- 원본 값: 덤프 파일은 마스킹하지 않는다(비밀번호·토큰·개인정보 포함). 화면과 `manifest.json` 에도 검색어와 발견 문자열을 원문으로 남기며(검색어는 앞 80자), 대시보드 `/evidence/` 는
  `dump/` 를 제공하지 않는다. 점검이 끝나면 디렉터리를 삭제한다. 앱의 파일 이름은 그대로 기록되므로 이름에 계정 정보가 든 앱은 `manifest.json` 도 같은 기준으로 다룬다.
- 파일 이름: Windows 에서 쓸 수 없는 문자와 긴 경로는 저장 이름을 바꾸고 원래 경로를 `manifest.json` 의 `source` 에 남긴다. 심볼릭 링크는 따라가지 않고 대상만 기록한다.
- 메모리 검색 결과의 구역(Java 힙·네이티브 힙·스택·익명 메모리·파일 매핑)은 값이 남은 위치를 뜻한다. 로그아웃이나 화면 이동 뒤 다시 검색해 값이 지워졌는지 비교한다.
- 메모리 검색은 검색어·인코딩마다 100,000건에서 멈춘다. 짧거나 흔한 값이면 `상한에서 검색 중단` 으로 표시하고 `skipped` 에 남긴다. 읽지 못한 부분도 `skipped` 와
  `search.failed` 에 남으므로 `0건` 은 읽은 범위에 한한 결과다.
- `keychain` 은 앱 프로세스 안에서 값을 읽으므로 조회한 값이 앱 메모리에 남는다. 이어서 메모리를 검색하려면 앱을 다시 실행한 뒤 검색한다.
  `keychain.json` 에는 항목의 모든 속성(`attributes`)과 태그를 기록하고, 문자열이 아닌 값은 base64 로 적는다(`value_base64: true`).
- 화면이 꺼지거나 앱이 화면 밖에 있으면 Android 가 앱을 동결해 부착이 실패한다. 기기 화면을 켜고 앱을 전면에 띄운 뒤 실행한다.
- 확인 범위: Android 15 실기기에서 `files`(기기에서 계산한 SHA-256 과 일치), `memory`, `dex`(APK 의 `classes*.dex` 와 바이트 일치), `module` 확인. iOS 경로는 합성 자료로만 시험했으며
  탈옥 기기 확인 필요. Android 9–14 의 압축 DEX(cdex)는 저장하지 않고 `skipped` 에 남긴다. DEX 041 컨테이너(여러 DEX 가 한 파일)는 통째로 저장하며, 헤더를 지운 041 은 `--deep` 으로도
  찾지 못한다. `크기 추정` 으로 표시된 DEX 는 끝을 알 수 없어 메모리 구간의 끝까지 저장한 것이다.
  `헤더와 내용 불일치` 는 헤더는 온전하지만 `map_list` 가 맞지 않는 DEX 로, 일부만 남은 조각이거나 변조된 파일일 수 있다. 헤더의 크기 값만 바뀐 DEX 는 `map_list` 의 끝까지 저장하고
  크기를 고친다. 체크섬을 다시 계산한 파일은 목록의 `repaired` 에 `signature`·`checksum` 이 남는다 (메모리에서 내용이 바뀌었다는 뜻).
