# 명령

`xraygun` 의 명령마다 하는 일, 자주 쓰는 옵션, 출력을 읽는 방법을 정리한다. 점검을 처음부터 끝까지 따라 하려면 [점검 순서와 화면](usage.md)을 먼저 본다.

## 명령 목록

| 명령 | 하는 일 | 설명 |
|---|---|---|
| `init` | 설정 파일 `xraygun.yaml` 생성 | [설정 파일](configuration.md) |
| `doctor` | 도구 설치와 기기 연결 확인 | [doctor](#doctor) |
| `devices` | 연결된 기기의 상태 확인, 점검할 기기 선택 | [기기 준비](devices.md) |
| `pull` | Android 기기에서 APK 추출과 디컴파일 | [pull](#pull) |
| `serve`, `start` | 자동 점검과 웹 대시보드 서버 실행. `start` 는 터미널 화면도 함께 실행 | [점검 순서와 화면](usage.md) |
| `tui` | 실행 중인 서버에 터미널 화면으로 접속 | [점검 순서와 화면](usage.md) |
| `watch` | 판정 변화와 로그를 한 줄씩 출력 | [점검 순서와 화면](usage.md) |
| `status` | 결과 요약 | [status](#status) |
| `store` | 앱이 저장한 값 | [store](#store) |
| `values` | 시험 값 등록과 민감 표시 | [values](#values) |
| `vulns`, `vuln` | 취약 항목 목록, 항목 하나의 설명과 근거 | [vulns, vuln](#vulns-vuln) |
| `manual` | 수동 점검표와 도구가 읽지 못하는 저장소 | [manual](#manual) |
| `set`, `note` | 판정과 비고 입력 | [set, note](#set-note) |
| `run` | 자동 점검 다시 실행 | [run](#run) |
| `report` | 보고서 저장 | [report](#report) |
| `items` | 체크리스트 항목과 표준 번호 | [items](#items) |
| `checks`, `checklists`, `standards` | 자동 점검, 내장 체크리스트, 표준 조회 | [checks, checklists, standards](#checks-checklists-standards) |
| `hooks` | 후킹 연결과 스크립트 관리 | [후킹](hooks.md) |
| `flows` | 트래픽 가져오기, 목록, 캡처 세션 | [트래픽과 프록시](traffic.md) |
| `proxy`, `ca` | 기기 프록시 설정과 해제, 프록시 CA 확인, 설치, 해제 | [트래픽과 프록시](traffic.md) |
| `dump` | 앱 파일, 메모리, DEX, 모듈, Keychain 덤프 | [덤프와 iPhone 접속](dump.md) |
| `ssh` | 탈옥 iPhone 접속과 저장소 읽기 | [덤프와 iPhone 접속](dump.md) |

옵션 전체는 `xraygun <명령> --help` 에 나온다.

## 공통 옵션

| 옵션 | 쓰는 명령 | 뜻 |
|---|---|---|
| `--server URL` | 위 표의 `status` 부터 `report` 까지, `tui`, `watch` 등. 서버가 실행 중이어야 함 | 접속할 서버. 기본값은 `http://127.0.0.1:8765`. `values` 는 생략하면 프로젝트의 서버를 찾음 |
| `-p FILE` | `serve`, `start`, `pull`, `doctor`, `devices`, `items`, `values` 등 | 설정 파일. 기본값은 현재 폴더의 `xraygun.yaml` |
| `--demo [android\|ios]` | `-p` 를 쓰는 명령 (`dump`, `ssh`, `hooks init`, `hooks new` 제외) | 설정 파일과 기기 없이 시뮬레이션으로 실행 |
| `--json` | 목록과 결과를 보는 명령 | 다른 프로그램에서 읽을 JSON 출력 |

- 오류는 `오류: ...` 로 표준 오류에 출력하고 종료 코드 1 로 끝난다. 성공하면 취약 항목이 있어도 0 이다.
- 연결된 기기가 없는 `devices`, 저장소를 읽지 못한 `store`, 없는 번호를 조회한 `standards` 도 1 이다. Ctrl+C 로 멈추면 130 이며, `serve`, `watch`, `store --watch` 는 0 이다.
- 앱에서 읽은 비밀번호, 토큰, 개인정보는 원문으로 나온다. 그대로 노출된 값은 노란색이며, 색이 없는 출력에서는 앞에 `!` 가 붙는다. 출력을 공유하기 전에 내용을 확인한다.

## 시뮬레이션으로 따라 하기

이 장의 출력은 시뮬레이션에서 얻은 것이며 `...` 은 줄인 부분이다. 서버를 켜 두고 다른 터미널에서 명령을 실행하며, `pull`, `values` 처럼 `-p` 를 쓰는 명령에는 `--demo` 를 붙인다.

```bash
xraygun serve --demo android
```

- 실시간 갱신을 보여 주려고 `frida-server` 실행 여부와 화면 보호 설정 등이 20초마다 바뀐다. 그래서 일부 항목은 판정도 바뀐다.
- 통신 기록과 프록시, CA 상태는 임시 폴더의 `xraygun-demo-android`(iOS 는 `xraygun-demo-ios`)에 남아 다음 실행에 이어진다. 처음 상태로 돌리려면 서버를 끄고 이 폴더를 삭제한다.
- `--demo` 바로 뒤에 쓴 말은 플랫폼으로 읽는다. `플랫폼 값 오류` 가 나오면 `xraygun flows import --demo android capture.har` 처럼 플랫폼을 함께 적는다.

## status

저장된 값, 판정, 수동 점검표에 남은 수를 한 화면에 모은다.

```bash
xraygun status
xraygun status --group STORAGE,NETWORK --status fail  # 분류와 판정으로 좁힌 항목 표
xraygun status --wide   # 모든 항목의 표, 비고 전체
xraygun status --json   # 기기, 점검 환경, 앱 파일 정보까지 포함
```

```
x-raygun  com.example.demoapp 1.4.2   Pixel 6 (demo), Android 13   2026-12-30 11:32 점검

저장된 값  ...행, 표시된 값 ...개
                      저장된 행  표시된 값
SharedPreferences             4          2  토큰, 비밀번호
DataStore                     2          1  토큰
SQLite, Room                  5          6  비밀번호, 카드번호, 토큰
내부 파일                     1  자동 표시 없음, 직접 확인
...

취약 ...건, 이 중 심각도 상 ...건
수동 점검표를 뺀 ...개 항목 중 ...개 적용. 의심 근거가 있어 확인할 항목 ...개, 직접 확인만 남은 항목 ...개

저장소       취약     ...  01 03 06 ...
...

수동 점검표 ...개 중 ...개 남음  → xraygun manual
  도구가 판단할 수 없어 직접 확인할 항목, 단서 있음 ...개

먼저 고칠 취약점  ...건 중 6건, 심각도, 노출된 값, 공격 난이도 순
STORAGE-01  저장한 값이 원문이거나 다른 앱에 열려 있음
            휴대폰을 손에 넣은 사람이 계정 정보를 그대로 볼 수 있음
...
```

- `표시된 값` 은 도구가 알아본 값과 직접 민감 표시한 값이다. `자동 표시 없음, 직접 확인` 은 안전하다는 뜻이 아니다.
- `저장소` 줄의 `01` 은 STORAGE-01 이다.
- `의심 근거가 있어 확인할 항목` 은 의심스러운 값이나 동작을 찾은 `확인필요` 항목이다. `직접 확인만 남은 항목` 은 찾은 것이 없어 절차대로 확인하면 된다.
- 수동 점검표의 항목은 따로 센다([판정 기준](verdicts.md#수동-점검표)).
- 항목 표의 `(고정)` 은 직접 판정한 항목, `(점검중)` 은 지금 점검하는 항목이다.

## store

앱이 저장한 값을 보여 준다. Android 의 SharedPreferences, SQLite, 외부 저장소, 로그와 iOS 의 UserDefaults, Keychain, Core Data 등을 저장소로 나눈다. 이름은 `xraygun store` 로 확인하고, 전체 목록은 [설계 문서 14.2절](../../SPEC.md#142-읽는-곳과-저장소-목록-xraygunstoressourcespy-classifypy)에 있다.

### 모든 값 보기

점검은 저장된 값을 모두 읽는 것에서 시작한다. 로그는 맨 뒤에 나온다.

```bash
xraygun store --all                  # 200행까지. 전체는 --full
xraygun store --all --find 010-1234  # 이름이나 값에 이 글자가 든 행만
xraygun store --all --marked         # 표시된 값이 있는 행만. --exposed 와 같음
xraygun store db --all               # 저장소 하나만
```

```
prefs  shared_prefs/auth.xml  SharedPreferences
  ...
  user_pw     ! P@ssw0rd!  비밀번호
  user_id     demo_user
...
db  databases/app.db › users  SQLite, Room
  1행  id: 1   username: demo_user   password: ! P@ssw0rd!   card_number: ! 1234-5678-9012-3456
  2행  id: 2   username: wal_user   password: ! WalPass#2024   card_number: ! 4111-1111-1111-1111
...
```

제목 줄은 저장소, 경로, 표 이름 순서이다. 파일로 저장하거나 `xraygun store --all --full | findstr password`(macOS, Linux 는 `grep`) 처럼 다른 명령에 넘기면 행마다 저장소와 경로를 함께 적는다.

### 저장소와 표 하나씩 보기

```bash
xraygun store                           # 저장소 목록과 저장된 행, 표시된 값의 수
xraygun store db                        # 저장소 하나의 모든 표
xraygun store db users                  # 표 하나. 이름은 일부만 적어도 됨
xraygun store --find P@ssw0rd           # 모든 저장소에서 찾기
xraygun store db users --csv users.csv  # 표를 CSV 파일로 저장
xraygun store db --refresh              # 기기에서 다시 읽은 뒤 표시
```

```
SQLite, Room  /data/data/com.example.demoapp/databases/  백업에 포함
지운 행도 파일에 남을 수 있음

app.db › users  20 KB  마지막 변경 2024-05-01
           id  username   password        card_number
      integer  text       text            text
  ─────────────────────────────────────────────────────────────
   1        1  demo_user  ! P@ssw0rd!     ! 1234-5678-9012-3456
   2        2  wal_user   ! WalPass#2024  ! 4111-1111-1111-1111
  2행   표시된 값 4개
```

표마다 100행, 값마다 400자까지 보여 주며 `--full` 은 읽은 내용을 모두 보여 준다. CSV 는 수식으로 읽힐 수 있는 값 앞에 `'` 를 붙이며, 원문이 파일로 남으므로 점검이 끝나면 삭제한다.

### 새로 저장되는 값 보기

```bash
xraygun store --watch               # Ctrl+C 로 끝냄
xraygun store --watch --timeout 60  # 60초 뒤 끝냄
```

```
11:39:18  + 앱 로그  6행
        시각                태그          내용
...
 +2135  12-30 12:15:32.827  LoginManager  ! login request user=demo_user password=P@ssw0rd!
...
```

앱을 쓰는 동안 새로 생기거나 바뀐 행이 이어서 나온다. 확인 간격은 설정 파일의 [`stores.interval`](configuration.md)이다.

### 읽는 방법과 한계

| 플랫폼 | 읽는 방법 | 읽을 수 없을 때 |
|---|---|---|
| Android | 디버그 앱은 `run-as`, 그 밖에는 루트 권한 | 기기가 없으면 최근 `xraygun dump files` 결과 |
| iOS | [SSH 계정](dump.md#탈옥-iphone-에-ssh-로-접속)을 등록한 탈옥 기기 | 최근 `files`, `keychain` 덤프 |

- 기기에는 쓰지 않는다. 읽은 값은 서버 메모리에만 두며, 저장소를 읽는 것만으로 판정이 바뀌지는 않는다.
- 저장소마다 최근 파일 500개, 표마다 5,000행(그 뒤에서 노출된 값이 있는 행은 500개까지 더), 로그는 최근 5,000줄까지 읽는다. 한 번에 256 MiB 까지 읽고 나머지는 다음에 이어서 읽는다.
- 기기 연결이 끊기면 읽은 내용을 그대로 두고, 다시 연결되면 이어서 확인한다.

## values

도구가 알아보지 못한 민감한 값을 알려 준다. 자동 표시는 이름과 모양으로 찾으므로 진료 메모나 네 자리 비밀번호처럼 앱의 뜻을 알아야 하는 값은 놓친다.

```bash
xraygun values mark --path databases/app.db --name users.username --label 이름  # 이름으로 표시
xraygun values add --mark            # 값으로 표시. 값은 실행한 뒤 입력
xraygun values add --label 비밀번호  # 앱에 입력할 시험 값 등록
xraygun values list                  # 아는 값 전체와 찾은 자리. 설정, 통신, 후킹에서 얻은 값 포함
xraygun values remove 8a869a17f3     # 목록의 번호로 삭제
```

```
민감 표시: databases/app.db 의 users.username (번호 8a869a17f3, 지금 저장된 값 2개) → 저장소 다시 판정
```

| 방법 | 대상 | 판정 |
|---|---|---|
| `mark` | 그 파일의 그 이름. 설정 파일은 키, DB 는 `표.열`, JSON 은 `profile.memo` 같은 경로. `store --all` 에 나온 대로 입력 | 내용과 관계없이 취약 |
| `add --mark` | 저장소, 로그, 통신에 있는 같은 값 | 종류와 관계없이 취약 |
| `add` | 위와 같음 | 비밀번호, PIN, 토큰, 카드번호, 휴대폰번호 등은 취약. 이름, 이메일 등은 확인필요. 휴대폰번호는 `+82` 를 붙이거나 구분 기호를 뺀 표기도 찾음 |

- 값은 명령줄에 쓸 수 없다. 화면에 보이지 않게 입력받거나 `cat value.txt | xraygun values add -` 처럼 표준 입력의 첫 줄을 읽는다.
- 값은 네 글자 이상이어야 한다(한글 이름은 세 글자). 더 짧은 값과 `1234` 같은 흔한 값은 `mark` 로 표시한다.
- `--label` 을 생략하면 이메일이나 카드번호처럼 모양으로 알 수 있는 종류만 정하고 나머지는 확인필요로 판정한다. 짧은 숫자처럼 우연히 같을 수 있는 값도 확인필요가 될 수 있다.
- 등록, 표시, 삭제하면 관련 항목을 바로 다시 판정한다. 서버가 꺼져 있거나 기기 연결이 끊겨 있으면 다음에 점검할 때 적용한다.
- 등록한 값과 표시는 상태 파일 옆의 `values.json` 에 원문으로 남는다.
- 시뮬레이션에서 등록한 값과 표시는 서버를 끄면 사라진다.

## vulns, vuln

```bash
xraygun vulns                          # 취약 항목
xraygun vulns review --group PLATFORM  # 앱 연동 분류의 확인필요 항목
xraygun vuln STORAGE-01                # 항목 하나의 설명과 근거
xraygun vuln STORAGE-01 --full         # 긴 값, 모든 근거, 점검 조건까지
```

`vulns` 는 먼저 고칠 순서로 항목을 나열하고 항목마다 대표 근거를 하나씩 보여 준다.

```
취약 ...건

심각도 상  ...건
...
STORAGE-07     민감한 값을 로그나 오류 보고에 기록함
               ! login request user=demo_user password=P@ssw0rd!
...
수동 점검표 ...개 중 ...개 남음  → xraygun manual
  이 목록에 없는 항목, 도구가 판단할 수 없어 직접 확인, 단서 있음 ...개
```

판정은 `fail`, `review`, `pass`, `na`, `pending`, `error`, `running`, `all` 이나 `취약` 같은 한글 이름으로 쓴다. 수동 점검표의 항목은 나오지 않지만 `--json` 에는 있으며 `lane` 이 `manual` 이다.

`vuln` 은 취약점의 뜻, 이 앱에서 찾은 근거, 악용 과정, 고치는 방법과 코드 예시, 다시 확인하는 방법, 표준 번호를 차례로 보여 준다.

```
취약  STORAGE-01  심각도 상  저장소

저장한 값이 원문이거나 다른 앱에 열려 있음
...
이 앱에서 찾은 근거  ...건, 이 중 의심 근거 ...건
  shared_prefs/auth.xml
    ...
    user_pw              ! P@ssw0rd!
  ...
  SharedPreferencesImpl$EditorImpl.putString
    ...
    user_pw              ! hunter2!x
      호출한 코드 com.example.demoapp.SessionManager.saveCredentials(SessionManager.java:18)
...
```

`찾았으나 나오지 않은 것` 은 검색했지만 일치한 것이 없었다는 기록이며, 그것만으로 양호가 되지는 않는다.

## manual

도구만으로 끝낼 수 없어 사람이 확인할 것을 모은다. 수동 점검표의 항목과, 도구가 읽지 못하는 `[수동]` 저장소의 두 가지이다.

```bash
xraygun manual          # 점검표 항목과 [수동] 저장소 목록
xraygun manual CODE-04  # 점검표 항목의 설명과 확인할 것
xraygun set CODE-04 pass --note "server rejects old builds"  # 점검표 항목의 결과
xraygun manual 9        # 9번 저장소의 경로, 이유, 탐색 방법
xraygun manual 9 --result fail --note "key is hardcoded"     # 저장소의 결과. fail, review, pass
xraygun manual 9 --result none --note ""                     # 결과와 비고 지우기
```

```
수동 점검표  ...개 중 ...개 남음
도구가 판단할 수 없어 사람이 확인하는 항목이며 확인하기 전에는 양호로 보면 안 됨

  자동으로 찾은 단서 있음  ...개
    CRYPTO-08      토큰과 키에 쓰는 난수 확인 필요  심각도 중  단서 ...건
                   토큰, 키, 인증 번호를 만드는 코드에 Random과 Math.random이 없고 SecureRandom만
                   쓰이는지 확인
...

구조상 볼 수 없는 곳  저장소 ...곳
   1  [수동] Android Keystore의 키 원문                                     and-keystore-key
...
아직 자동으로 못 보는 곳  저장소 ...곳
   9  [수동] SQLCipher로 암호화한 DB                                        and-sqlcipher
...
```

- 단서가 있는 항목이 먼저 나온다. 취약이 된 항목은 `vulns` 로, 오류가 된 항목은 `vulns error` 로 옮겨진다.
- `구조상 볼 수 없는 곳` 은 기기 구조 때문에 꺼낼 수 없는 곳이다. `아직 자동으로 못 보는 곳` 은 사람이 열어 볼 수 있는 곳이다.
- 번호는 플랫폼에 따라 다르므로 목록에서 확인한다.

```
저장: 9번 SQLCipher로 암호화한 DB → 취약, 비고: key is hardcoded
점검 항목의 판정은 바뀌지 않음 → 바꾸려면 xraygun set STORAGE-01 fail
```

저장소의 결과는 앱별로 저장되고 보고서의 `직접 확인한 저장소` 에 실린다.

## set, note

```bash
xraygun set STORAGE-01 fail --note "token stored in shared_prefs" --by tester1
xraygun note NETWORK-01 "retry with Burp"  # 비고만 변경
xraygun note NETWORK-01 ""                 # 직접 쓴 비고 삭제. 도구의 요약이 다시 나옴
xraygun set STORAGE-01 pending             # 결과를 지우고 처음부터 다시 점검
```

```
STORAGE-01 내부 저장소 민감 데이터 비암호화 저장: 취약 (수동 판정 고정) - 비고: token stored in shared_prefs
NETWORK-01 Android 평문 통신 허용 설정: 취약 (잠금 해제) - 비고: retry with Burp
STORAGE-01 내부 저장소 민감 데이터 비암호화 저장: 미점검 (잠금 해제)
```

| 값 | 한글 이름 | 결과 |
|---|---|---|
| `pass`, `fail`, `review`, `na` | `양호`, `취약`, `확인필요`, `해당없음` | 판정을 고정. 자동 점검이 바꾸지 않음 |
| `pending` | `미점검` | 고정을 풀고 결과, 증적, 비고를 지운 뒤 다시 점검 |

`pending` 으로 지운 내용은 되돌릴 수 없다. 판정만 다시 자동으로 받으려면 `xraygun run STORAGE-01 --include-locked` 를 쓴다. `--by` 는 이력과 보고서에 적을 판정자이며 기본값은 `cli` 이다.

## run

```bash
xraygun run STORAGE-07 NETWORK-01        # 항목 지정
xraygun run STORAGE-01 --include-locked  # 고정을 풀고 자동 결과로 교체
xraygun run --all                        # 자동 점검이 있는 모든 항목. 고정한 항목과 해당없음은 제외
xraygun run --all --include-locked       # 고정한 항목까지
```

```
STORAGE-07: 자동 점검 실행 요청 완료
NETWORK-01: 자동 점검 실행 요청 완료
```

- 요청만 하고 바로 끝난다. 결과는 `watch`, `status` 나 화면에서 확인한다.
- 고정한 항목은 `수동 판정 고정 항목 → 잠금 유지` 오류로 거부한다. 여러 항목 가운데 하나라도 거부되면 나머지는 실행하고 종료 코드 1 로 끝난다.
- `--include-locked` 는 비고를 남긴다. 실행할 수 있는 점검이 없으면 직접 정한 판정과 고정도 그대로 둔다.
- 기기가 연결되지 않았으면 앱 파일 점검만 실행하고 기기 점검은 연결될 때까지 미룬다. 자동 점검이 없는 항목은 `수동 점검 항목 (자동 점검 없음)` 오류가 난다.

## report

```bash
xraygun report -o report.md                           # 전체. -o 를 생략하면 화면에 출력
xraygun report --sections summary,fail -o summary.md  # 고른 절만
xraygun report --format json -o report.json           # JSON, 늘 전체
```

서버의 현재 결과를 담으므로 판정을 마친 뒤 저장한다. 같은 이름의 파일은 묻지 않고 덮어쓴다. 증적의 원문이 들어가므로 전달하기 전에 확인한다. 절의 이름과 형식은 [보고서](reports.md)에 있다.

## items

체크리스트의 항목, 심각도, 플랫폼, 표준 번호를 서버 없이 보여 준다.

```bash
xraygun items                                 # 프로젝트의 체크리스트. 없으면 내장 체크리스트
xraygun items --group STORAGE --platform ios  # 분류와 플랫폼으로 좁힘
xraygun items --checklist my_checklist.yaml   # 다른 체크리스트 파일
xraygun items --platform ios --json           # 설명, 점검 절차, 자동 점검 설정까지
```

항목을 고치거나 더하는 방법은 [항목과 플러그인 추가](extending.md)에 있다.

## checks, checklists, standards

서버와 네트워크 없이 도구에 든 목록을 조회한다. 항목과 표준의 관계는 [점검 항목과 표준](checks.md)에 있다.

```bash
xraygun checks      # 자동 점검의 이름, 플랫폼, 설명
xraygun checklists  # 내장 체크리스트의 이름과 버전
xraygun standards MASWE-0006 MASTG-TEST-0226 M9  # MASVS, MASWE, MASTG, Mobile Top 10 번호 조회
```

```
 ID               구분                분류                 플랫폼
...
 MASWE-0006       MASWE               MASVS-STORAGE        android, ios
   제목 Sensitive Data Not Excluded From Backup   MASVS 매핑 MASVS-STORAGE-2
   URL https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0006/
...
MASWE-0006: CWE: 212, 313
MASTG-TEST-0226: MASWE: MASWE-0063
```

표 아래에는 연결된 CWE 와 MASWE 번호가 나온다.

## pull

Android 기기에 설치된 앱의 APK 를 PC 로 가져온다. iOS 는 지원하지 않는다.

```bash
xraygun pull --list                # 설치한 앱의 목록. target.package 에 적을 이름 확인
xraygun pull                       # 추출만
xraygun pull --decompile --update  # 추출, 디컴파일, 설정 파일 갱신
xraygun pull --out work/apk        # 저장할 폴더 지정. 기본은 .xraygun/apk
```

추출하면 파일 목록, 앱 정보, 설정의 `target` 에 적을 값이 나온다.

```
APK 추출: com.example.demoapp (demo(시뮬레이션)) → work\apk
...
산출물 정보 저장: ...
...
  version: 1.4.2 (versionCode 142)
  sdk: minSdk 21, targetSdk 28
  debuggable: True
  signer: 미수집
...
xraygun.yaml target 권장 값:
  apk: work\apk\base.apk
```

- `apktool` 과 `jadx` 가 설치되어 있으면 `--decompile` 의 권장 값에 `manifest`, `source_dir` 등이 더 나온다.
- `signer: 미수집` 은 `apksigner` 가 없어 서명자를 기록하지 못했다는 뜻이다. 추출에는 문제가 없다.
- `--update` 는 설정 파일에서 해당 값만 고치고 주석은 남긴다. `target` 을 한 줄(`{ }`)로 적은 파일은 전체를 다시 쓰므로 주석이 사라진다. `--demo` 나 `--json` 과 함께 쓸 수 없다. 자세한 준비 방법은 [설정 파일](configuration.md#android-앱-파일-준비)에 있다.

## doctor

점검에 필요한 도구와 기기, 후킹, 트래픽의 상태를 확인한다. 도구가 없으면 표 아래 `조치` 에 설치 방법이 나온다.

```bash
xraygun doctor         # 도구와 연결된 기기. xraygun.yaml 이 있으면 프로젝트까지
xraygun doctor --demo  # 시뮬레이션
```

```
 구성 요소            용도                   플랫폼   상태                   경로 / 상세
...
 jadx                 APK Java 소스 복원     android  미설치
 Android 기기         adb 연결 상태          android  연결됨 (시뮬레이션)    demo(시뮬레이션)
                      (target.device)
...
조치
  jadx: jadx 설치 후 PATH 등록 (github.com/skylot/jadx 릴리스) - ...
...
```

`미설치` 가 모두 문제인 것은 아니다. 점검할 플랫폼과 기능에 필요한 행만 본다.

| 행 | 확인하는 것 |
|---|---|
| `Android 기기`, `iOS 기기` | 점검할 기기의 연결. 끊겼으면 상세에 이유 |
| `기기 사용자` | 기기의 사용자 목록과 설정의 `target.extra.user` |
| `frida`, `브리지 번들` | PC 의 Frida 패키지, 도구에 든 Frida 용 파일 |
| `frida-server (기기)` | 기기에서 실행 중인지, PC 와 버전이 같은지 |
| `후킹 스크립트` | 스크립트 수와 오류 수 |
| `프록시 리스너` | 설정한 주소에서 프록시가 실행 중인지 |
| `기기 프록시`, `프록시 CA 신뢰` | Android 기기의 프록시 설정과 CA 설치 상태 |
| `트래픽 수신` | 서버가 트래픽을 받는지, 캡처 세션 |

설정에서 끈 기능은 `비활성` 으로 나온다. `--json` 은 표와 설정을 함께 출력하고, 토큰 같은 비밀 설정값은 `설정됨 (N자)` 로 가린다.

## 문제 해결

| 표시 | 할 일 |
|---|---|
| `서버 연결 실패: ... → 'xraygun serve' 실행 여부와 --server 값 확인` | 서버를 켠다. 포트를 바꿨으면 `--server http://127.0.0.1:9000` 처럼 주소 지정 |
| `프로젝트 설정 파일 없음: xraygun.yaml` | 설정 파일이 있는 폴더에서 실행하거나 `-p` 로 지정. 없으면 `xraygun init` |
| `서버가 이 명령을 지원하지 않는 버전` | 서버를 끄고 지금 설치된 버전으로 다시 시작 |
| `adb 사용 불가` | `xraygun devices` 로 기기 연결 확인([기기 준비](devices.md)) |
| `기기에 패키지 ... 미설치` | `xraygun pull --list` 로 패키지 이름 확인. 업무 프로필의 앱이면 `target.extra.user` 지정 |
| `지금 읽은 저장소에 이 경로와 이름의 값 없음` | `xraygun store --all` 에 나온 경로와 이름을 그대로 입력. 이미 만든 표시는 `values remove` 로 삭제 |
