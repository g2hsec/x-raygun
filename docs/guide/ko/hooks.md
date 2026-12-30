# 후킹

앱이 실행 중에 부르는 함수(값 저장, 암호화, 통신, 생체 인증 등)를 Frida 로 기록하고, 그 기록으로 점검 항목을 판정한다. 내장 스크립트를 쓰는 방법과 스크립트를 직접 만들어 항목에 연결하는 방법을 설명한다.

> - 점검 권한이 있는 앱과 기기에만 사용한다.
> - 기본 설정은 함수에 넘긴 값을 원문으로 저장한다. 비밀번호와 토큰이 증적 폴더와 보고서에 남는다. 후킹 기록을 가려서 저장하려면 점검 전에 `traffic.mask_mode` 를 `full` 로 둔다([설정 파일](configuration.md)).

## 준비

1. 루팅한 Android 기기나 탈옥한 iOS 기기에서 `frida-server` 를 실행한다. PC 의 `frida` 와 버전이 같아야 한다([기기 준비](devices.md)).
2. `xraygun.yaml` 에서 후킹을 켠다. 기본값은 꺼짐이다.

   ```yaml
   hooks:
     enabled: true
   ```

   서버가 실행 중이면 다시 시작한다.

3. `xraygun doctor` 에서 `frida`, `브리지 번들`, `frida-server (기기)` 행이 정상인지 본다.

기기가 없으면 `xraygun serve --demo android` 로 시뮬레이션을 볼 수 있다. iOS 후킹은 실기기에서 확인하지 못했다.

## 빠른 시작

```bash
xraygun serve                     # 서버를 켜면 앱에 자동으로 연결
xraygun hooks status              # 다른 터미널에서 연결 상태와 스크립트 확인
xraygun hooks events --follow     # 기록되는 호출을 실시간으로 표시
```

기기 화면을 켜고 앱을 앞에 띄운 채 로그인, 결제 같은 기능을 쓴다. 호출이 기록되면 관련 항목의 판정이 갱신된다. 대시보드와 터미널 화면의 `후킹` 탭에서도 같은 일을 할 수 있다([점검 순서와 화면](usage.md)).

`status` 처럼 서버에 접속하는 `hooks` 명령은 `http://127.0.0.1:8765` 를 쓴다. 서버의 포트를 9000으로 바꿨으면 `--server http://127.0.0.1:9000` 을 붙인다.

`xraygun hooks status` 의 첫 줄은 상태, 기기, Frida 버전, 스크립트 수, 기록 수, 켜진 우회 스크립트이다.

```
상태 부착됨 (Demo App pid 4242 (attach)) / 기기 demo Android 14 / frida 호스트 17.26.2 기기 17.26.2 (일치) / 스크립트 32 (로드됨 31) / 관찰 271건 / 우회 없음
```

| 상태 | 뜻 |
|---|---|
| `미부착` | 연결하지 않음 |
| `앱 대기` | 앱이 꺼져 있음. 3초마다 확인하고 실행되면 연결 |
| `연결 중`, `기동 후 부착 중` | 연결하거나 앱을 새로 켜는 중 |
| `부착됨` | 기록 중 |
| `분리됨` | 연결이 끊겨 다시 시도하는 중. `frida-server` 가 꺼져 있으면 30초마다 확인 |
| `오류` | 자동으로 해결되지 않음. 원인을 고치고([문제 해결](#문제-해결)) `xraygun hooks attach` 로 다시 연결 |

## 연결과 다시 시작

```bash
xraygun hooks attach                   # 자동 연결을 껐거나 끊긴 연결을 바로 다시 시도할 때
xraygun hooks restart --mode spawn     # 앱을 새로 켜고 새 세션 시작
xraygun hooks detach                   # 스크립트를 모두 내리고 연결 끊기
```

| 방식 | 동작 | 쓰는 때 |
|---|---|---|
| `attach` (기본값) | 실행 중인 앱에 연결 | 평소 |
| `spawn` | 앱을 다시 켜고, 앱의 코드가 실행되기 전에 스크립트 적용 | 앱이 시작할 때의 호출을 볼 때. StrictMode(RESILIENCE-13), WebView 디버깅(RESILIENCE-16) 등 |

- `restart` 는 지금까지의 관측을 비우고 새 세션을 만든다. 다른 계정이나 새 빌드로 점검할 때 쓴다.
- 세션의 기록은 증적 폴더(기본값 `.xraygun/evidence/`)의 `hooks/<세션>/` 에 저장한다. 시작할 때 최근 20개(`hooks.keep_sessions`)를 뺀 오래된 세션은 지우고, 판정이나 지정한 증적에 쓰인 세션은 남긴다.
- 서버를 다시 켜면 24시간 안의 같은 앱, 같은 기기의 기록을 이어받는다. 다른 세션은 `xraygun hooks import hk-20261113-143952-4242` 처럼 세션 번호(`hooks/` 아래의 폴더 이름)로 합친다.
- 도구를 강제로 끝내거나 `spawn` 중에 연결이 끊기면 앱이 멈춰 있을 수 있다. 기기에서 앱을 강제 종료하고 다시 실행한다.

## 호출 확인과 증적 지정

```bash
xraygun hooks events --script storage_writes_android --kind evidence --limit 2
xraygun hooks events --item STORAGE-01 --json                                 # 이벤트 번호 seq 확인
xraygun hooks pin 119 --item STORAGE-01 --note "token saved after login"     # 해제는 hooks unpin
```

```
[14:39:52] storage_writes_android 증적 android.app.SharedPreferencesImpl$EditorImpl.putString(auth_token, Zx9TfQ2pL7mN4vB8kQaW3eR5tY7u) [prefs-write, plaintext, plaintext-sensitive] → STORAGE-01 x4
```

한 줄은 시각, 스크립트, 종류, 함수와 넘긴 값, 태그, 항목, 횟수 순서이다. 최근 100건을 보여 준다. 수는 `--limit` 으로 바꾸고(최대 1000), `--since 118` 을 붙이면 118번 다음의 호출부터 보여 준다.

`pin` 은 호출 하나를 항목의 증적으로 남긴다. 이벤트 번호는 세션마다 따로 매기고, `--session` 이 없으면 현재 세션에서 찾는다. 이전 세션의 호출은 꼭 `--session` 으로 세션을 적는다. 적지 않으면 `알 수 없는 증적 참조` 로 끝나거나 번호가 같은 다른 호출이 지정된다.

## 스크립트 켜고 끄기

```bash
xraygun hooks list                                # 이 플랫폼의 스크립트. 내장 전체는 --builtin
xraygun hooks load my_script --param limit=20     # 적용 또는 다시 적용. 값은 JSON 으로 해석
xraygun hooks unload my_script
```

| 모드 | 화면 표시 | 하는 일 | 자동 적용 |
|---|---|---|---|
| `observe` | `관측` | 호출만 기록 | 예 |
| `custom` | `사용자` | 호출 기록과 판정. 직접 만든 스크립트의 기본값 | 예 |
| `probe` | `프로브` | 앱이 후킹을 알아채는지 시험 | 아니오 |
| `technique` | `우회` | 루팅 탐지나 피닝 우회처럼 앱의 동작을 바꿈 | 아니오 |

- `관측` 스크립트는 모든 모드를 통틀어 마지막에 적용한 것일 때만 내리거나 다시 적용할 수 있고, 아니면 `409` 오류가 난다. 다시 적용하려면 `xraygun hooks restart` 를 쓴다.
- `unload` 로 내린 스크립트는 `load` 나 `restart` 를 실행할 때까지 적용되지 않는다. 늘 빼 둘 스크립트는 `hooks.disabled` 에 적고 서버를 다시 시작한다.

### 우회 스크립트

내장된 우회 스크립트는 없다. 직접 만들거나 받은 파일의 첫 줄에 `// @xraygun mode: technique` 을 먼저 적고 `hooks/` 에 넣은 뒤, `xraygun hooks load` 나 `후킹` 탭에서 켠다. 이 줄이 없는 파일은 일반 스크립트로 보고 자동으로 적용한다.

켜져 있는 동안 아래 항목은 판정을 보류해 `확인필요` 가 된다. 스크립트를 내리면 다시 판정한다.

- 머리말 `items` 에 적은 항목
- 이름이 `bypass_root_*`, `bypass_jailbreak_*`, `bypass_debugger_*`, `bypass_biometric_*` 이면 루팅, 탈옥, 디버거 탐지와 생체 인증 항목
- 이름에 `pinning` 이나 `ssl` 이 있거나 `items` 에 NETWORK-04, 05, 06 이 있으면 피닝 판정. 그동안 받은 트래픽도 피닝의 근거에서 제외

다시 연결되어도 우회 스크립트는 자동으로 켜지지 않는다. 켜 둔 시간은 보고서에 남는다.

### 후킹 탐지 시험

```bash
xraygun hooks probe
```

앱이 후킹을 알아채고 막는지(RESILIENCE-10) 시험한다. 보호 기능이 있는 앱은 종료될 수 있으므로 다른 점검을 마친 뒤 실행한다. 확인 질문은 `--yes` 로 생략한다.

| 시험한 뒤의 앱 | 판정 |
|---|---|
| 종료되지 않고 시험용 훅이 동작함 | `취약` |
| 같은 세션에서 크래시 없이 두 번 종료됨 | `양호` |
| 한 번만 종료됨, 크래시로 종료됨, 시험하지 않아도 비슷한 때에 종료됨, 아무 반응이 없음 | `확인필요` |

앱이 한 번 종료되면 다시 실행하고, 연결된 뒤 한 번 더 시험한다. `hooks restart` 를 하면 종료 횟수를 처음부터 다시 센다.

## 서버 없이 실행

```bash
xraygun hooks run --duration 60                      # 60초 동안 기록하고 스크립트별 요약 출력. 기본 30초
xraygun hooks run --script my_script --mode spawn    # 자동으로 적용되지 않는 스크립트 추가
xraygun hooks run --demo --duration 4                # 시뮬레이션
```

기록은 증적 폴더에 남고, 나중에 켠 서버가 이어받는다. 같은 프로젝트의 서버가 실행 중이면 거절한다. 연결이나 스크립트 적용에 실패하면 종료 코드가 1이다. Ctrl-C 로 멈추면 앱을 재개하고 스크립트를 내린 뒤 요약 없이 끝난다.

## 스크립트 만들기

`hooks/` 폴더에 Frida JavaScript 파일을 두면 연결할 때 자동으로 적용한다. 폴더는 `xraygun init` 이나 `xraygun hooks init` 이 만든다.

```bash
xraygun hooks new token_store --template java-method --platform android --items STORAGE-01
xraygun hooks lint                                   # 머리말, 문법, Frida 17 호환 검사
xraygun hooks run --duration 60
```

1. `new` 로 틀을 만든다. 틀은 `basic`, `java-method`, `objc-method`, `native-export` 가 있다.
2. `__CLASS__` 같은 자리를 실제 이름으로 바꾼다.

   ```js
   // @xraygun name: token_store
   // @xraygun platforms: android
   // @xraygun items: STORAGE-01
   Java.perform(function () {
     const Store = xr.javaUse("com.example.app.TokenStore");
     if (!Store) { xr.progress("unsupported", { detail: "TokenStore" }); return; }
     const hooked = xr.hookAll(Store, "save", function (args, ret) {
       xr.evidence("TokenStore.save", args, { tags: ["token-save"], backtrace: xr.bt() });
     });
     xr.progress("hooked", { hooked: hooked, failed: hooked > 0 ? 0 : 1 });
   });
   ```

3. `xraygun.yaml` 이 있는 폴더에서 `lint` 를 실행한다. 다른 곳에서 실행하면 `검사할 스크립트 없음` 으로 끝난다. 오류가 있는 스크립트는 적용되지 않는다.
4. `run` 으로 시험한 뒤 서버를 켠다. 서버를 켠 채 고쳤으면 `xraygun hooks load token_store` 로 다시 적용한다.

### 머리말

파일의 첫 40줄에 `// @xraygun 키: 값` 형식으로 적는다. 전체 키는 [HOOKS.md 4절](../../HOOKS.md#4-머리말-문법)에 있다.

| 키 | 값 |
|---|---|
| `name` | 소문자, 숫자, 밑줄. 내장 스크립트와 이름이 같으면 내장 대신 적용 |
| `platforms`, `mode` | `android`, `ios` 와 위 표의 모드 |
| `items` | 결과를 연결할 항목 ID. 쉼표로 여러 개 |
| `autorun` | 연결할 때 자동 적용. `custom` 과 `observe` 의 기본값은 `true` |
| `params` | `xr.params` 로 읽는 값. 설정의 `hooks.params` 로 바꿈 |
| `timeout` | 적용 제한 시간(5–300초). `probe` 와 `technique` 에 적으면 이 시간이 지난 뒤 자동으로 내림 |

머리말이 없는 Frida 스크립트도 `custom` 으로 적용하지만, 항목에 연결되지 않아 판정에는 쓰이지 않는다.

### 결과 보내기

| 함수 | 하는 일 |
|---|---|
| `xr.evidence(api, args, {ret, tags, items, backtrace})` | 호출 기록 |
| `xr.verdict(item, status, summary)` | 항목 판정. `custom` 에서 머리말 `items` 의 항목에만 |
| `xr.finding(status, summary)` | 발견한 사실의 판정. `observe` 에서는 쓸 수 없음 |
| `xr.log(level, msg)`, `xr.file(name, mime, buf)` | 로그와 파일 |
| `xr.progress("hooked", {hooked, failed, detail})` | 건 훅의 수. 보내지 않거나 0이면 호출이 없다는 사실을 보조 근거로도 쓰지 않음 |

훅은 `xr.hookAll`(Java), `xr.objcHook`(Objective-C), `xr.cHook`(네이티브)으로 건다. Frida 17 의 API 만 쓰고 `recv().wait()` 는 쓰지 않는다. 나머지 함수는 [HOOKS.md 6절](../../HOOKS.md#6-xr-프리루드-api), Frida 16 과의 차이는 [9절](../../HOOKS.md#9-frida-17-호환-규칙-16--17-이전표)에 있다.

### 항목에 연결

- 서버를 시작할 때 `custom` 과 `observe` 스크립트를 `items` 의 항목에 연결한다. 서버를 켠 채 파일을 추가하거나 `items` 를 바꿨으면 서버를 다시 시작한다. 체크리스트 파일은 바뀌지 않는다.
- 체크리스트에 없는 ID 는 경고하고 `해당 없음` 항목은 건너뛴다. 연결하지 않으려면 `hooks.autobind: false` 로 둔다.
- 스크립트의 판정과 기록된 호출 가운데 가장 나쁜 결과가 항목에 남는다. 스크립트가 `pass` 를 보내도 다른 호출이 취약하면 `취약` 이다([HOOKS.md 15절](../../HOOKS.md#15-자동-연결과-판정-규칙)).
- 체크리스트에 직접 넣는 방법은 [항목과 플러그인 추가](extending.md)에 있다.

## 문제 해결

| 증상 | 할 일 |
|---|---|
| `frida-server 연결 실패` | 기기에서 루트로 실행. 30초 안에 자동으로 연결 |
| `frida-server 프로토콜 불일치` | 기기의 `frida-server` 를 PC 의 `frida` 와 같은 버전으로 교체 |
| `부착 시간 초과`, `앱이 응답하지 않음` | 기기 화면을 켜고 앱을 앞에 띄움. 화면 밖의 앱은 Android 가 멈춤 |
| 연결한 뒤 앱이 종료됨 | 앱의 보호 기능이나 크래시. 증적 폴더의 `hooks/<세션>/` 에서 `crash_*.txt` 확인 |
| `관찰 …초, 앱 이벤트 …건 → 세션 지속 후 재평가` | 앱을 끄지 않고 기능을 쓰며 연결을 2분 넘게 유지 |

다른 문구는 [HOOKS.md 19절](../../HOOKS.md#19-문제-해결), 내장 스크립트의 태그와 제약은 [17절](../../HOOKS.md#17-내장-스크립트-카탈로그와-태그)과 [18절](../../HOOKS.md#18-운용-주의-사항)에 있다.
