# 설정 파일

점검할 앱과 기기, 분석할 파일, 후킹과 트래픽 설정을 `xraygun.yaml` 하나에 적는다. 이 장에서는 설정 파일을 만들고, 분석할 앱 파일을 준비하고, 키의 뜻과 기본값을 찾아본다.

## 설정 파일 만들기

```bash
xraygun init                                   # 현재 폴더에 xraygun.yaml 생성
xraygun init -o example.yaml --name "Example App"
xraygun doctor                                 # 고친 설정과 기기 연결 확인
```

- 생성된 파일의 주석을 보며 `target` 부터 채운다. 나머지는 기본값으로 두어도 된다.
- `init` 은 설정 파일 옆에 후킹 스크립트를 넣는 `hooks/` 폴더도 만든다. 이미 있는 설정 파일은 덮어쓰지 않고 오류로 끝난다.
- 설정 파일을 읽는 명령은 `-p FILE` 로 파일을 고른다. 생략하면 현재 폴더의 `xraygun.yaml` 을 쓴다.
- `xraygun serve --demo android` 처럼 `--demo` 를 붙이면 설정 파일 없이 시뮬레이션으로 실행한다.
- 실행 중인 서버는 설정 파일을 다시 읽지 않는다. 설정을 고치면 서버를 다시 시작한다.

## 설정 예시

### Android

```yaml
name: "Example App (Android)"
target:
  platform: android
  package: com.example.app
  device: ADB_SERIAL                 # adb devices 에 나오는 값. 기기가 한 대면 비워 둠
  api_hosts: [api.example.com, auth.example.com:8443]
  apk: .xraygun/apk/base.apk         # 아래 세 줄은 xraygun pull --decompile --update 가 채움
  manifest: .xraygun/apk/decompiled/apktool_base/AndroidManifest.xml
  source_dir: .xraygun/apk/decompiled
  extra:
    user: 10                         # 업무 프로필에 설치한 앱일 때만
```

### iOS

```yaml
name: "Example App (iOS)"
target:
  platform: ios
  package: com.example.app
  device: IOS_UDID
  api_hosts: [api.example.com]
  ipa: work/app-decrypted.ipa        # 복호화한 IPA
```

### 후킹과 트래픽

`target` 은 위의 예시와 같이 적고 아래 블록을 더한다. 기기 준비는 [후킹](hooks.md)과 [트래픽과 프록시](traffic.md)를 참고한다.

```yaml
hooks:
  enabled: true                   # PC 의 frida 와 버전이 같은 frida-server 필요
  mode: attach                    # 앱이 시작되는 구간부터 보려면 spawn
  params:
    text_fields_android: {sensitive_hints: [password, pin, otp, 계좌, 주민]}
traffic:
  enabled: true
  proxy_tool: mitmproxy
  proxy_listen: 127.0.0.1:8080
  transport: usb
  first_party_hosts: ["*.example.com"]
  pii_markers: [tester01@example.com, "010-1234-5678"]   # 앱에 입력한 시험 값
```

## Android 앱 파일 준비

코드와 매니페스트를 점검하려면 APK 와 디컴파일한 결과가 필요하다.

### xraygun pull 사용

```bash
xraygun pull -p xraygun.yaml --list                 # 설치된 앱 목록. 고른 앱을 target.package 에 적음
xraygun pull -p xraygun.yaml --decompile --update   # APK 추출, 디컴파일, 설정 갱신
```

- APK 는 설정 파일이 있는 폴더의 `.xraygun/apk/` 에 저장한다. `--out DIR` 로 바꾼다.
- `--decompile` 은 base.apk 와 기능 split 을 `apktool` 과 `jadx` 로 디컴파일한다. 도구가 없으면 설치 방법만 알리고 계속한다. ABI, 언어, 화면 밀도 split 은 코드가 없어 제외한다.
- `--update` 는 `target` 의 경로만 고치고 주석은 남긴다. `target` 을 한 줄(`{ }`)로 적은 파일은 전체를 다시 쓰므로 주석이 사라진다. 그때는 `--update` 를 빼고 실행한 뒤 출력된 권장 값을 직접 옮겨 적는다.
- APK 의 해시, 버전, 서명자는 `artifact.json` 에 기록되고 보고서에 실린다. 서명자를 읽으려면 `apksigner` 가 필요하다.

옵션과 출력 예시는 [명령](commands.md)에 있다.

### 직접 준비

```bash
mkdir work
adb shell pm path com.example.app                      # package:/data/app/.../base.apk (split 포함)
adb pull /data/app/.../base.apk ./work/base.apk
apktool d -f -o ./work/apktool ./work/base.apk         # AndroidManifest.xml, res/xml, apktool.yml
jadx -d ./work/jadx ./work/base.apk                    # sources/, resources/
```

```yaml
target:
  apk: work/base.apk
  manifest: work/apktool/AndroidManifest.xml      # res/xml 과 apktool.yml 은 같은 폴더에서 찾음
  source_dir: work/jadx                           # jadx 출력 폴더 전체 (sources 와 resources 의 위 폴더)
  extra:
    manifests: [work/apktool_split_feature/AndroidManifest.xml]   # 기능 split 이 있을 때만
```

`apktool` 이 없으면 `manifest` 에 `work/jadx/resources/AndroidManifest.xml` 을 적어도 된다.

### 앱 코드가 모자랄 때

코드에서 찾는 점검은 찾은 것이 없어도 `확인필요` 로 남는다. 앱 코드를 다 읽지 못했으면 그 이유가 함께 나온다. 이유를 보고 코드를 채운 뒤 다시 점검한다.

| 이유 | 할 일 |
|---|---|
| `앱 코드 미확보 (…)`: 클래스가 없거나 라이브러리뿐이거나, 절반 넘게 디컴파일에 실패했거나, 패킹이 의심됨 | `source_dir` 경로 확인. 패킹된 앱은 실행 중에 `xraygun dump dex` 로 DEX 를 꺼내 디컴파일하고 그 폴더를 지정 |
| 일부 컴포넌트, Gradle 모듈, DEX·APK·JAR·AAR 이 빠졌거나 smali 로만 있음 | 빠진 부분을 디컴파일해 `source_dir` 아래에 추가 |
| `source_dir` 가 앱 전체인지 확인할 수 없음 | `apk` 나 `manifest`(iOS 는 `ipa` 나 `app_dir`)도 지정하고, `source_dir` 는 디컴파일 결과의 최상위로 지정 |
| `앱 로직이 … 코드에 있어 점검 범위 밖`: React Native, Flutter, Cordova, Unity, .NET 등 | 전용 도구로 복원해 직접 확인 |
| `크기 상한 초과 제외`: 2 MiB 를 넘는 파일(`res/values` 의 XML 은 32 MiB) | 증적에 적힌 파일을 직접 확인 |

- 라이브러리 코드가 많아 결과가 섞이면 `source.grep` 의 `exclude_prefixes` 로 범위를 줄인다. 방법은 [항목과 플러그인 추가](extending.md)에 있다.
- `gradle.lockfile` 이나 `build.gradle` 이 있으면 `source_dir` 에 두거나 `extra.sca_files` 로 지정한다. 라이브러리 점검(`sca.osv`)이 이름과 버전을 더 찾는다.

### 새 빌드로 바꿀 때

1. 새 APK 를 추출하고 다시 디컴파일한다.
2. 같은 빌드를 기기에 설치한다.
3. `xraygun run --all` 로 전체를 다시 점검한다. 직접 판정해 고정한 항목은 빠지므로 따로 확인한다.

서버는 `target` 에 적은 파일이 바뀌면 정적 점검을 스스로 다시 실행한다(`engine.watch_inputs`). 다시 점검하지 않은 결과는 `이전 빌드 결과`, `입력 빌드 불일치`, `기기 앱 빌드 불일치` 로 표시되고 양호의 근거에서 빠진다.

`apk`(iOS 는 `ipa`)를 지정하지 않으면 버전만 비교하므로, 버전이 같은 다른 빌드를 구분하지 못한다. 이때는 `xraygun set STORAGE-01 pending` 처럼 항목을 미점검으로 되돌려 다시 점검한다. 이 명령은 그 항목의 결과, 증적, 비고를 지우며 되돌릴 수 없다.

## iOS 앱 파일 준비

App Store 에서 받은 앱은 실행 파일이 암호화되어 있어 문자열을 읽지 못한다. 복호화한 IPA 를 사용한다. `ipa` 만 적으면 도구가 증적 폴더에 압축을 풀어 읽는다. 아래 명령은 앱의 권한 목록인 entitlements 를 직접 뽑을 때만 실행한다.

```bash
unzip -q ./work/App.ipa -d ./work/ipa                 # Payload/App.app
codesign -d --entitlements :- ./work/ipa/Payload/App.app > ./work/entitlements.plist   # macOS 전용
```

```yaml
target:
  platform: ios
  package: com.example.app
  ipa: work/App.ipa                 # 또는 app_dir: work/ipa/Payload/App.app
  source_dir: work/src              # Swift/ObjC 소스가 있을 때
  extra:
    entitlements: work/entitlements.plist   # 앱에서 읽지 못할 때만. codesign 으로 저장한 파일
    process: ExampleApp                     # 로그를 거를 프로세스 이름. 앱에서 읽지 못할 때만
```

## 키 목록

- 상대 경로는 설정 파일이 있는 폴더를 기준으로 한다. `~` 로 시작하는 경로도 쓸 수 있다.
- `engine`, `stores`, `hooks`, `traffic` 에 모르는 키나 범위를 벗어난 값이 있으면 오류로 끝난다.
- 최상위, `server`, `target` 의 모르는 키는 오류가 나지 않는다. 적은 값이 적용되지 않으면 철자를 확인한다.

### 기본 설정

| 키 | 기본값 | 설명 |
|---|---|---|
| `name` | `앱 취약점 진단` | 화면과 보고서에 표시할 프로젝트 이름 |
| `checklist` | `mobile_masvs_ko` | 내장 체크리스트 이름(`xraygun checklists`) 또는 YAML 파일 경로 |
| `state_file` | `.xraygun/state.json` | 판정, 비고, 증적을 저장하는 파일. 다시 시작하면 이어서 사용. `null` 이면 저장하지 않음 |
| `run_on_start` | `true` | 서버를 시작할 때 자동 점검 1회 실행 |
| `server.host` | `127.0.0.1` | 대시보드와 API 의 주소. `0.0.0.0` 이나 `::` 은 인증 없는 API 와 원문 증적을 네트워크에 노출 |
| `server.port` | `8765` | 대시보드와 API 의 포트 |
| `engine.max_parallel` | `4` | 동시에 실행하는 점검 수(1–64). 나머지는 `대기` 로 표시 |
| `engine.device_poll` | `5` | 기기 연결을 확인하는 간격(초, 0–86400). `0` 이면 확인하지 않고 늘 연결된 것으로 봄 |
| `engine.watch_inputs` | `true` | `target` 의 앱 파일이 바뀌면 정적 점검을 다시 실행 |
| `stores.watch` | `true` | 서버를 켜 둔 동안 앱 저장소의 변경을 계속 확인. 기기에는 쓰지 않음. `false` 면 화면에서 직접 켬 |
| `stores.interval` | `3` | 저장소 변경을 확인하는 간격(초, 0.5–3600) |

### target

| 키 | 기본값 | 설명 |
|---|---|---|
| `platform` | `android` | `android` 또는 `ios` |
| `package` | 없음 | Android 패키지 이름이나 iOS 번들 ID. 공백, 따옴표 같은 문자가 있으면 오류 |
| `device` | 비움 | adb 시리얼이나 iOS UDID. 비우면 연결된 기기를 사용하고, 2대 이상이면 지정해야 함. `0` 으로 시작하는 숫자는 따옴표로 감쌈. `demo` 는 시뮬레이션 |
| `api_hosts` | `[]` | TLS 를 점검할 서버. `host`, `host:port`, `https://host:port/path` 형식이며 기본 포트는 443 |
| `ssh` | 비움 | 탈옥 iPhone 의 SSH 계정 이름. `xraygun ssh add` 로 등록하며 주소와 비밀번호는 적지 않음. 비우면 등록한 계정이 하나일 때 사용, `false` 면 저장한 덤프만 읽음 |
| `sensitive_names` | `[]` | 이 앱에서 비밀값을 담는 키, 컬럼, 로그 이름(200개까지). 난독화된 이름을 알아냈을 때 추가. `*` 는 아무 글자 (`k7`, `usr_*_cd`) |
| `apk` | 없음 | APK 경로. `androguard` 가 있으면 매니페스트를 직접 읽음 |
| `manifest` | 없음 | 디코딩한 `AndroidManifest.xml`. `apk` 보다 먼저 사용 |
| `source_dir` | 없음 | jadx 나 apktool 의 출력 폴더, 또는 소스 폴더 |
| `ipa` | 없음 | IPA 경로 |
| `app_dir` | 없음 | 압축을 푼 `.app` 폴더. `ipa` 보다 먼저 사용 |
| `evidence_dir` | `state_file` 옆의 `evidence/` | 증적을 저장하는 폴더. 대시보드가 이 폴더의 파일을 보여 주므로 다른 파일을 넣지 않음 |

아래 키는 드물게 쓴다. `target.extra` 아래나 `target` 바로 아래에 적는다.

| 키 | 설명 |
|---|---|
| `user` | Android 사용자 번호. 업무 프로필이나 보안 폴더에 설치한 앱일 때 지정([기기 준비](devices.md)) |
| `manifests` | 기능 split 의 `AndroidManifest.xml` 목록. base 의 매니페스트와 합쳐 점검 |
| `res_dir` | Android `res/xml` 이 매니페스트나 `source_dir` 와 다른 곳에 있을 때의 폴더 |
| `entitlements` | iOS entitlements plist 경로 |
| `process` | 후킹할 프로세스의 이름이나 pid. iOS 에서는 로그를 거를 때도 사용 |
| `sca_files` | 라이브러리 점검이 더 읽을 파일(`gradle.lockfile`, `Podfile.lock`, `Package.resolved` 등) |

### hooks

사용 방법은 [후킹](hooks.md)에 있다.

| 키 | 기본값 | 설명 |
|---|---|---|
| `enabled` | `false` | 후킹 사용 |
| `scripts_dir` | `hooks` | 직접 만든 스크립트(`*.js`)의 폴더. 한 단계 아래 폴더까지 읽음 |
| `mode` | `attach` | `attach` 는 실행 중인 앱에 연결. `spawn` 은 앱을 다시 시작해 첫 화면 전의 동작부터 관측 |
| `autostart` | `true` | 서버를 시작하거나 기기가 다시 연결되면 자동으로 연결. `false` 면 `xraygun hooks attach` 로 시작 |
| `autobind` | `true` | 직접 만든 스크립트의 머리말 `items` 에 적은 항목에 관측 결과를 연결 |
| `builtin` | `auto` | 사용할 내장 스크립트. `auto`(체크리스트가 쓰는 것), `all`, `none`, 이름 목록 |
| `disabled` | `[]` | 적용하지 않을 스크립트 이름 |
| `params` | `{}` | 스크립트별 값. `{스크립트 이름: {키: 값}}` 형식이며 스크립트의 기본값을 바꿈. 체크리스트의 `args` 에 같은 키가 있으면 그 값이 우선 |
| `remote` | 비움 | USB 대신 접속할 frida-server 의 `host:port` |
| `remote_token` | 비움 | `remote` 의 접속 토큰 |
| `version_policy` | `warn` | PC 와 기기의 Frida 버전이 다를 때 `strict`(오류), `warn`(경고), `ignore`(로그만) |
| `keep_sessions` | `20` | 남겨 둘 후킹 세션 폴더 수(1–1000). 시작할 때 오래된 것부터 삭제하며, 판정이나 지정한 증적에 쓰인 세션은 남김 |

아래는 시간과 한도이다. 연결이 자주 끊기거나 스크립트가 늦게 적용될 때 바꾼다.

| 키 | 기본값 | 범위 | 설명 |
|---|---|---|---|
| `device_timeout` | `10` | 1–120 | 기기를 찾는 시간(초) |
| `attach_timeout` | `20` | 5–300 | 앱을 찾아 연결하는 시간(초) |
| `script_timeout` | `30` | 5–300 | 스크립트 하나를 적용하는 시간(초) |
| `load_budget` | `120` | 30–900 | 처음에 스크립트를 모두 적용하는 시간(초). 넘으면 나머지는 연결된 뒤에 이어서 적용 |
| `resume_grace` | `7` | 0–60 | `spawn` 에서 앱을 멈춰 두는 최대 시간(초). Android 는 10초 안에 재개하지 않은 앱을 강제 종료하므로 8 이하 권장 |
| `wait_for_app` | `true` | 참, 거짓 | `attach` 에서 앱이 꺼져 있으면 `앱 대기` 상태로 3초마다 다시 확인 |
| `reconnect` | `true` | 참, 거짓 | `attach` 에서 연결이 끊기면 다시 연결 |
| `reconnect_delay` | `5` | 1–300 | 첫 재연결까지의 시간(초). 실패할 때마다 2배, 최대 60초 |
| `reconnect_max` | `10` | 0–100 | 이어서 시도하는 재연결 횟수. `0` 이면 재연결하지 않음 |
| `max_events` | `5000` | 100–100000 | 스크립트마다 메모리에 두는 기록 수 |
| `max_file_bytes` | `5242880` | 1024–104857600 | 스크립트가 보내는 파일 하나의 최대 크기 |
| `restore_hours` | `24` | 0–720 | 다시 시작할 때 같은 앱과 기기의 이전 기록을 불러오는 기간(시간). `0` 이면 불러오지 않음 |

스크립트를 만들 때 쓰는 `bridges`, `bridges_dir`, `runtime`, `spawn_aux` 는 [설계의 프로젝트 설정](../../SPEC.md#31-프로젝트-설정-xraygunyaml-xraygunconfigpy)에 설명이 있다.

### traffic

사용 방법은 [트래픽과 프록시](traffic.md)에 있다.

| 키 | 기본값 | 설명 |
|---|---|---|
| `enabled` | `false` | 트래픽 수집과 분석 사용 |
| `proxy_tool` | `mitmproxy` | `mitmproxy`, `burp`, `caido` |
| `proxy_listen` | `127.0.0.1:8080` | 기기가 접속할 프록시의 `host:port`. `wifi` 와 `wireguard` 에서는 PC 의 LAN 주소로 변경 |
| `transport` | `usb` | 기기에서 프록시까지의 경로. `usb`, `wifi`, `wireguard`(mitmproxy 전용), `manual` |
| `ca_file` | 비움 | 프록시 CA 인증서(PEM, DER). 비우면 mitmproxy 의 기본 위치에서 찾음 |
| `first_party_hosts` | `[]` | 앱 개발사가 운영하는 도메인. `*.example.com` 형식 가능. 비우면 `target.api_hosts`, 그다음 앱 코드에서 찾은 호스트 |
| `ignore_hosts` | `[]` | 저장과 판정에서 뺄 호스트 |
| `pii_markers` | `[]` | 앱에 입력한 시험 값(각 4자 이상). 통신과 후킹 기록에서 같은 값을 찾아 `marker:번호` 로 기록 |
| `mask_mode` | `off` | 통신과 후킹 기록의 저장 방식. 아래 설명 참고 |
| `ingest_token` | 비움 | 프록시가 기록을 보낼 때 쓰는 토큰(16자 이상). 환경 변수 `XRAYGUN_INGEST_TOKEN` 이 우선. 비우면 같은 PC 의 요청만 받음 |
| `allow_remote_ingest` | `false` | 다른 PC 의 프록시에서 오는 기록 허용. `ingest_token` 필수 |
| `watch_dir` | 비움 | 프록시가 내보낸 파일을 자동으로 가져올 폴더 (`*.har *.xml *.json *.csv *.mitm *.txt *.log`) |
| `import_dirs` | `[]` | API 로 파일을 가져올 때 읽도록 허용할 폴더. 설정 파일 폴더와 증적 폴더는 늘 허용 |
| `auto_session` | `true` | 진행 중인 캡처 세션이 없으면 시작할 때 자동으로 만듦 |

- `mask_mode`: `off` 는 원문을 저장한다. `full` 은 비밀값과 개인정보를 가리고, `partial` 은 `full` 과 같되 통신 기록에 JWT 의 헤더와 클레임을 남긴다(서명과 개인정보 클레임은 가림). 판정 규칙은 세 값에서 같다. 이미 저장한 기록은 바뀌지 않고, 저장소와 로그 점검의 증적은 어느 값에서도 원문이다.
- `pii_markers`: `partial` 과 `full` 에서는 프록시 애드온이 비밀번호, 토큰 같은 값을 먼저 가리므로 이름이나 메모 같은 일반 입력값을 고른다.
- 다른 PC 의 프록시를 쓸 때는 `allow_remote_ingest` 보다 그 PC 에서 `ssh -L 8765:127.0.0.1:8765` 로 연결하는 방법을 권한다.
- 서버 포트(8765)를 점검 기기에 `adb reverse` 로 연결하지 않는다. 기기의 모든 앱이 인증 없이 API 를 쓸 수 있게 된다.

아래 키는 요청을 보낸 앱을 가려내는 설정과 저장 한도이다.

| 키 | 기본값 | 범위 | 설명 |
|---|---|---|---|
| `min_attribution` | `0.6` | 0.0–1.0 | 점검 대상 앱의 요청으로 볼 최소 점수 |
| `uid_lookup` | `true` | 참, 거짓 | Android 의 소켓 목록을 읽어 요청을 보낸 앱 확인. 셸 권한으로 읽지 못하면 루트 권한으로 읽음. `usb` 전송과 iOS 는 해당 없음 |
| `foreground_sampler` | `false` | 참, 거짓 | 캡처 중 화면에 떠 있는 앱을 1초마다 확인해 판단에 사용 (Android) |
| `wireguard_apps` | `[]` | 64개까지 | WireGuard 앱의 Included Applications 에 넣은 패키지. 대상 앱 하나만 넣으면 터널의 요청을 그 앱의 것으로 봄 (Android) |
| `wireguard_peer` | `10.0.0.1` | IP 주소 | WireGuard 터널 안의 기기 주소 |
| `max_flows` | `5000` | 100–200000 | 메모리에 두는 요청 수 |
| `body_limit` | `262144` | 0–4194304 | 파일에 저장하는 본문의 최대 크기(바이트) |
| `body_preview` | `4096` | 0–65536 | 목록에서 미리 보는 본문의 크기(바이트) |
| `bodies_max_mb` | `1024` | 64–65536 | 저장한 본문 전체의 최대 크기(MB) |
| `import_max_mb` | `64` | 8–2048 | 가져올 HAR 과 Caido JSON 파일의 최대 크기(MB) |
| `persist` | `true` | 참, 거짓 | 요청을 파일에 기록. 256 MB 마다 새 파일로 나누고 이전 파일 5개까지 보관 |
| `scan_binary` | `true` | 참, 거짓 | 바이너리 본문에 든 글자도 검사 |
| `tracker_list` | 비움 | 파일 경로 | 추적 도메인 목록(DuckDuckGo TDS, Exodus JSON, 도메인 목록). 내장 목록은 없음 |

앱을 가려내는 자세한 규칙은 [설계의 플로우 서비스](../../SPEC.md#1312-플로우-서비스-xraygunflowsservicepy-수집가져오기분류귀속트리거)에 있다.

## 저장되는 파일

`.xraygun/` 에는 앱에서 읽은 비밀번호, 토큰, 개인정보가 원문으로 남는다. Git 에 커밋하지 말고 점검이 끝나면 삭제한다. 자세한 주의는 [보안과 한계](security.md)에 있다.

| 위치 | 내용 |
|---|---|
| `.xraygun/state.json` | 판정, 비고, 증적, 이력. 해석하지 못하면 원본을 `.bak` 사본으로 남기고 저장된 판정 없이 시작 |
| `.xraygun/values.json` | `xraygun values` 나 화면에서 등록한 시험 값과 민감 표시 |
| `.xraygun/apk/` | `xraygun pull` 이 추출한 APK 와 디컴파일 결과 |
| `evidence/artifact.json` | 앱 파일의 해시, 버전, 서명자 |
| `evidence/screenshots/`, `evidence/ipa/` | 스크린샷, 압축을 푼 IPA |
| `evidence/hooks/<세션>/` | 후킹 기록(`*.jsonl`), 스크립트 로그, 스크립트가 보낸 파일, 크래시 기록 |
| `evidence/flows/` | 요청 기록(`flows.jsonl`), 본문(`bodies/`), 캡처 세션, 가져오기 기록 |
| `evidence/flows/device_state.json` | 기기의 원래 프록시 설정과 CA 변경 기록. `xraygun proxy restore` 가 사용하므로 기기를 되돌리기 전에 지우지 않음 |
| `evidence/stores/manual.json` | 직접 확인한 저장소의 결과와 비고 |
| `evidence/dump/` | `xraygun dump` 의 결과. 앱의 원본 데이터이며 대시보드로 열 수 없음 |

`evidence/` 는 `target.evidence_dir` 의 기본 위치인 `.xraygun/evidence/` 이다. `dump/` 를 뺀 파일은 대시보드에 접속할 수 있는 사람이면 누구나 열 수 있다. 기록 파일의 형식은 [설계의 후킹 증적](../../SPEC.md#137-후킹-증적복원병합)과 [플로우 저장소](../../SPEC.md#1311-플로우-저장소-xraygunflowsstorepy)에 있다.

## 오류와 경고

| 메시지 | 할 일 |
|---|---|
| `프로젝트 설정 파일 없음: …` | `xraygun init` 으로 만들거나 `-p` 로 경로 지정 |
| `… 에 알 수 없는 키: …` | 키의 철자와 들여쓰기 확인. 메시지 끝에 쓸 수 있는 키가 나옴 |
| `… 이상 … 이하의 정수 (현재 값: …)` | 키 목록의 범위 안으로 수정 |
| `target.package 형식 오류: …` | `package` 를 비우고 `xraygun pull --list` 를 실행해, 목록에 나온 이름을 그대로 입력 |
| `기기 2대 이상 연결 → …` | `target.device` 에 점검할 기기 지정 |
| `후킹 스크립트 디렉터리 없음: …` | `xraygun hooks init` 실행 |
| `transport: wifi 에서 proxy_listen 이 루프백 → 기기 도달 불가, …` | `traffic.proxy_listen` 을 PC 의 LAN 주소로 변경 |
| `실행 중인 서버 감지 (…)` | 같은 증적 폴더를 쓰는 서버를 끄거나, 다른 설정 파일과 증적 폴더 사용 |
| `상태 파일을 읽지 못함: …` | 그 파일을 연 편집기, 백신, 동기화 프로그램을 닫고 다시 시작 |
