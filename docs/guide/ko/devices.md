# 기기 준비

점검할 Android 기기나 iPhone 을 PC 에 연결하고, 앱 데이터 읽기, 후킹, 트래픽 점검에 필요한 권한을 갖춘다. 점검이 끝나면 [점검 뒤 되돌리기](#점검-뒤-되돌리기)의 순서로 기기를 원래 상태로 돌린다.

PC 에 필요한 도구는 [설치](install.md)를 참고한다. 이 장의 명령은 현재 폴더의 `xraygun.yaml` 을 읽는다. 파일이 없으면 먼저 `xraygun init` 으로 만든다([설정 파일](configuration.md)). 다른 파일은 `-p 파일` 로 지정한다.

하려는 점검에 따라 필요한 준비가 다르다.

| 하려는 일 | Android | iOS |
|---|---|---|
| 기기 정보, 로그, 화면 점검 | USB 디버깅 | USB 연결과 신뢰 |
| 앱이 저장한 파일과 DB 읽기 | 루팅 기기 또는 디버그 빌드 앱 | 탈옥 기기와 SSH 계정, 또는 저장한 덤프 |
| 후킹 | 루팅 기기와 `frida-server` | 탈옥 기기와 Frida 패키지 |
| 트래픽 | 기기 프록시와 프록시 CA | Wi-Fi 프록시와 프록시 CA (직접 설정) |

## 기기 확인과 선택

```bash
xraygun devices                       # 연결된 기기, 루팅·탈옥, 대상 앱, frida-server 상태
xraygun devices --use emulator-5554   # 점검할 기기 선택 (target.device 에 기록)
xraygun doctor                        # PC 도구와 기기 상태를 함께 확인
```

`xraygun devices` 는 기기에 쓰지 않고 상태만 읽는다. 할 일이 있으면 표 아래 `조치` 에 나온다.

| 상태 | 뜻 | 할 일 |
|---|---|---|
| `사용 가능` | 점검할 수 있음 | 없음 |
| `승인 필요` | USB 디버깅을 허용하지 않음 (Android) | 기기 화면의 `USB 디버깅 허용` 창에서 허용. 창이 없으면 개발자 옵션의 `USB 디버깅 권한 승인 취소` 를 누르고 케이블을 다시 연결 |
| `신뢰 필요` | PC 를 신뢰하지 않음 (iOS) | 잠금을 풀고 `이 컴퓨터를 신뢰` 창에서 신뢰 선택. 창이 없으면 케이블을 다시 연결하고, macOS 와 Linux 는 `idevicepair pair` 실행 |
| `잠김` | 재부팅 뒤 잠금을 풀지 않았거나 iPhone 이 잠김 | 화면 잠금 해제 |
| `응답 없음` | 기기나 `adb` 가 답하지 않음 | 케이블을 다시 연결. 계속되면 `adb kill-server` 실행 뒤 재시도 |
| `오류` | 복구 모드, USB 접근 권한 없음 등 | `조치` 에 적힌 방법 |

- 같은 플랫폼의 기기가 두 대 이상이면 점검할 기기를 지정해야 한다. 지정하지 않으면 기기 점검을 보류한다.
- `--use` 는 설정 파일의 `target.device` 만 바꾼다. 실행 중인 서버는 다시 시작해야 적용된다.
- `target.device` 를 직접 적을 때 `0` 으로 시작하는 숫자 시리얼은 `"0123456"` 처럼 따옴표로 감싼다. 따옴표가 없으면 YAML 이 8진수로 읽어 다른 값이 된다.
- 서버는 5초마다 연결을 확인하고 끊긴 이유를 화면과 실행 기록에 남긴다. 간격은 `engine.device_poll` 로 바꾼다([설정 파일](configuration.md)).

## Android

### USB 디버깅

1. 설정 > 휴대전화 정보에서 빌드 번호를 7번 눌러 개발자 옵션을 켠다.
2. 개발자 옵션에서 USB 디버깅을 켠다.
3. USB 로 연결하고 기기 화면의 `USB 디버깅 허용` 창에서 허용한다.
4. `xraygun devices` 에서 상태가 `사용 가능` 인지 확인한다.

### 업무 프로필과 보안 폴더

앱이 업무 프로필이나 Samsung 보안 폴더에만 설치되어 있으면 Android 사용자 id 가 다르다. 도구는 주 사용자(0)부터 차례로 앱이 설치된 사용자를 찾는다. 여러 사용자에 설치된 앱은 점검할 쪽을 직접 지정한다.

```bash
adb shell pm list users     # 사용자 id 확인
xraygun pull --list         # target.extra.user 에 적은 사용자의 앱 목록
```

```yaml
target:
  platform: android
  package: com.example.app
  extra:
    user: 10                # 0 주 사용자, 10 업무 프로필, 150 보안 폴더. 기기마다 다를 수 있음
```

0 이상의 정수가 아니면 기기 점검은 `오류` 가 된다. `xraygun doctor` 의 `기기 사용자` 행에서 기기에 있는 사용자인지 확인한다.

### 루팅 기기와 에뮬레이터

앱 데이터 폴더(`/data/data/<패키지>`)는 디버그 빌드 앱이거나 루트 권한이 있어야 읽을 수 있다. 루팅하지 않은 기기에서 출시된 앱을 점검하면 저장소 점검은 `확인필요` 로 남는다. 루팅 기기나 `adb root` 를 쓸 수 있는 에뮬레이터(Google Play 가 없는 Google APIs 이미지)를 권장한다.

- Magisk 기기는 처음 접근할 때 슈퍼유저 요청 창이 뜬다. 창은 잠시 뒤 저절로 거부되므로(Magisk 기본값 10초) 바로 `Shell`(`com.android.shell`)을 허용한다. 놓치면 그 점검은 접근 불가로 끝난다. Magisk 앱의 슈퍼유저 목록에서 `Shell` 을 허용으로 바꾸면 다음 주기에 다시 읽는다.
- `adb root` 를 쓰는 에뮬레이터의 `su` 는 `-c` 옵션이 없다. 이 장의 `adb shell "su -c '명령'"` 은 `adb shell "명령"` 으로 바꿔 실행한다. `adb root` 뒤에는 `adb reverse` 가 사라질 수 있으므로 프록시를 설정하기 전에 실행한다.
- Magisk 의 Zygisk DenyList 나 Shamiko 로 대상 앱에 루팅을 숨기면 앱이 루팅과 `frida-server` 를 보지 못할 수 있다. 이때 경고가 없다고 탐지 기능이 없는 것은 아니다. 탐지 점검은 숨김을 끄고 한다.

### frida-server 설치

후킹과 메모리 덤프에 필요하다. 루팅한 Android 10 이상에서 쓰며, 기기의 `frida-server` 와 PC 의 `frida` 는 버전이 같아야 한다.

1. PC 에 `frida` 가 없으면 [선택 패키지](install.md#선택-패키지)의 `hooks` 묶음을 설치한다. `pip show frida` 로 PC 의 버전을, `xraygun devices` 의 운영체제 칸에서 기기의 CPU 종류를 확인한다.
2. [Frida 배포 페이지](https://github.com/frida/frida/releases)에서 `frida-server-<버전>-android-<종류>.xz` 를 받는다. 종류는 `arm64`(`arm64-v8a`), `arm`(`armeabi-v7a`), `x86_64`, `x86` 이다.
3. 압축을 풀어 기기에 넣고 루트 권한으로 실행한다. 아래 예의 버전은 PC 의 버전으로 바꾼다.

```bash
unxz frida-server-17.26.2-android-arm64.xz                       # Windows 는 압축 프로그램으로 해제
adb push frida-server-17.26.2-android-arm64 /data/local/tmp/frida-server
adb shell "chmod 755 /data/local/tmp/frida-server"
adb shell "su -c '/data/local/tmp/frida-server -D'"              # 백그라운드 실행
xraygun devices                                                  # frida-server 칸이 실행 중, PC 와 일치인지 확인
```

종료하고 지우는 방법:

```bash
adb shell "su -c 'killall frida-server'"
adb shell "rm -f /data/local/tmp/frida-server"
```

- `frida-server` 는 재부팅하면 꺼진다. 다시 점검할 때는 실행 명령만 반복한다.
- `adb forward` 는 필요 없다. `hooks.enabled: true` 로 두고 서버를 시작하면 자동으로 연결하고, 앱이 꺼져 있으면 `앱 대기` 상태로 기다린다. 자세한 내용은 [후킹](hooks.md)에 있다.
- 메이저 버전이 다르면 연결하지 못한다. 그보다 작은 차이는 경고만 한다. `hooks.version_policy: strict` 이면 오류로 처리한다.
- adb 를 쓸 수 없는 기기는 `frida-server -l 0.0.0.0:27042` 로 실행하고 `hooks.remote` 에 `호스트:포트` 를 적는다. 같은 네트워크의 누구나 접속할 수 있으므로 점검용 네트워크에서만 쓰고 끝나면 종료한다.

### 프록시 설정

PC 에서 프록시를 먼저 실행한다([트래픽과 프록시](traffic.md)). 아래 명령은 기기 전체의 프록시를 바꾸므로 다른 앱의 통신도 PC 를 거친다.

```bash
xraygun proxy set --usb 8080            # USB: adb reverse 와 기기 프록시 127.0.0.1:8080
xraygun proxy set 192.168.0.10:8080     # Wi-Fi: PC 의 LAN 주소
xraygun proxy status                    # 전역·Wi-Fi 프록시, adb reverse, 연결 여부
xraygun proxy probe                     # 기기에서 프록시까지 연결되는지 확인
```

되돌리는 방법:

```bash
xraygun proxy clear                     # 프록시를 끄고 도구가 만든 adb reverse 제거
xraygun proxy restore                   # 도구가 바꾸기 전의 프록시 값으로 복구
```

- 설정은 명령이 끝난 뒤에도 기기에 남는다. 해제하지 않고 PC 의 프록시를 끄면 기기의 앱이 통신하지 못한다.
- 원래 프록시를 쓰던 기기는 `clear` 가 아니라 `restore` 로 되돌린다. 이전 값은 증적 폴더의 `flows/device_state.json` 에 기기마다 따로 있으므로, 프록시를 바꾼 그 기기를 연결하고 증적을 지우기 전에 실행한다.
- `proxy set` 이 실행되는 도중에 Ctrl-C 를 누르면 이전 값으로 되돌리고 끝난다.
- Wi-Fi 설정 화면에서 직접 넣은 프록시는 별개의 값이다. `clear` 로 지워지지 않으므로 같은 화면에서 끈다.

연결 방식은 `traffic.transport` 에 적는다.

| 값 | 방식 | 필요한 설정 |
|---|---|---|
| `usb` (기본) | USB 케이블과 `adb reverse` | 프록시가 PC 의 `127.0.0.1` 에서 기다리면 됨 |
| `wifi` | 같은 Wi-Fi 의 PC 주소 | 프록시와 `traffic.proxy_listen` 을 LAN 주소로 지정. 공유기의 단말 간 차단 여부 확인 |
| `wireguard` | mitmproxy 의 WireGuard 모드 | Flutter, 자체 소켓, QUIC 처럼 프록시 설정을 따르지 않는 앱에 사용 |
| `manual` | 직접 설정 | 없음 |

`wireguard` 는 WireGuard 앱의 Included Applications 에 대상 앱만 넣고 `traffic.wireguard_apps` 에 같은 패키지를 적는다. 그러면 터널의 통신을 대상 앱의 것으로 본다. 점검이 끝나면 WireGuard 앱에서 터널을 끄고 삭제한다.

### 프록시 CA 설치

HTTPS 내용을 보려면 기기가 프록시의 CA 를 믿어야 한다. CA 를 바로 설치하지는 않는다. CA 가 없는 상태, 사용자 저장소, 시스템 저장소의 순서로 나누어 캡처해야 앱의 인증서 검증을 판정할 수 있다. 단계별 세션은 [트래픽과 프록시](traffic.md)에 있다.

CA 파일은 `--file`, `traffic.ca_file`, mitmproxy 의 기본 위치 순으로 찾는다. mitmproxy 의 CA 는 처음 실행할 때 만들어진다. 현재 상태는 `xraygun ca check` 로 확인한다. 루트 권한이 없으면 사용자 저장소를 읽을 수 없으므로 기기의 신뢰할 수 있는 자격증명 화면에서 확인한다.

사용자 저장소 (루팅 불필요):

```bash
xraygun ca push             # 인증서를 기기의 Download 와 /data/local/tmp 에 복사
```

1. 설정 > 보안 > 암호화 및 사용자 인증 정보 > 인증서 설치 > CA 인증서를 연다. 메뉴 이름은 제조사마다 다를 수 있다.
2. `Download` 폴더의 `mitmproxy-ca.cer` 를 고른다. 파일 이름의 앞부분은 `traffic.proxy_tool` 에 적은 도구 이름이다.

targetSdk 24 이상인 앱은 디버그 빌드이거나 앱의 네트워크 보안 설정이 허용할 때만 사용자 저장소의 CA 를 믿는다.

시스템 저장소 (루트 필요):

```bash
xraygun ca install --dry-run            # 실행할 스크립트와 조건 확인, 확인 토큰 발급. 기기에 쓰지 않음
xraygun ca install --confirm TOKEN      # 발급된 토큰으로 설치 (10분 안에 한 번)
xraygun ca uninstall                    # 설치 해제
```

- 디스크의 `/system` 은 바꾸지 않는다. 기존 인증서에 프록시 CA 를 더한 임시 저장소를 원래 저장소 위에 덮어 두며, 재부팅하면 사라진다.
- 제조사의 보안 정책이나 `su` 구현에 따라 실패할 수 있다. 중간에 실패하면 덮어 둔 저장소를 자동으로 해제한다. 그 뒤에도 HTTPS 통신이 되지 않으면 `xraygun ca uninstall` 을 실행하거나 재부팅한다.

사용자 저장소의 CA 는 `ca uninstall` 로 지워지지 않는다. 설정 > 보안 > 신뢰할 수 있는 자격증명 > 사용자 탭에서 직접 지운다.

### 점검할 때의 기기 상태

아래 점검은 기기와 앱이 맞는 상태일 때만 의미 있는 결과가 나온다. 조회한 순간에 이상이 없었다는 결과는 보조 근거로만 쓴다([판정 기준](verdicts.md)).

| 점검 | 필요한 상태 |
|---|---|
| 저장소 | 로그인하고 주요 기능을 사용한 뒤 |
| 로그 | 앱을 실행한 채 로그인, 결제 같은 민감한 기능을 사용하는 동안 |
| 화면 캡처 방지, 화면 캡처 | 점검할 화면을 전면에 띄운 상태. 민감한 화면을 하나씩 열기 |
| WebView 디버깅 | WebView 화면을 연 상태, `user` 빌드 기기 |
| 앱의 디버그 허용 여부 | `user` 빌드 기기. `userdebug` 와 `eng` 기기는 모든 앱이 디버거에 노출되어 구분할 수 없음 |
| 클립보드 | 민감한 화면에서 값을 복사한 직후. Android 12 이상은 내용이 가려지므로 후킹이나 기기 화면으로 확인 |
| 루팅, 에뮬레이터, 계측 탐지 | 각각 루팅 기기, 에뮬레이터, `frida-server` 를 켠 기기에서 앱을 실행한 상태. 루팅과 계측 탐지는 경고나 기능 제한이 있는지 화면에서 직접 확인 |

### 저장소 점검이 확인필요로 남을 때

저장소 점검은 평문을 찾지 못해도 `양호` 로 판정하지 않는다. 증적에 읽지 못했거나 해석하지 못한 파일이 있으면 그 이유에 따라 처리한다. 모두 읽었으면 `저장소` 탭에서 값을 확인하고 직접 판정한다.

| 이유 | 할 일 |
|---|---|
| 앱 데이터 폴더 접근 불가 | 루트 권한 요청을 허용하거나 디버그 빌드로 점검 |
| 저장된 파일이나 항목이 없음 | 로그인하고 주요 기능을 사용한 뒤 재점검 |
| `미판정 N개, 사유 ...` | 이름이 적힌 파일을 직접 확인. 암호화된 DB, Realm, 구조를 알 수 없는 protobuf 등은 도구가 판정하지 못함 |
| `1회 읽기 상한 초과` | 파일이 많으면 다음 주기에 이어서 읽으므로 기다림. 줄지 않으면 `max_total_bytes` 를 올림 |
| `크기 초과` | 큰 파일의 뒷부분은 읽지 않음. `max_bytes` 를 올림 |
| `암호문 추정`, `해시 추정` | 키를 보관한 곳, 해시 알고리즘, 솔트, 반복 횟수를 확인 |

- 상한은 체크리스트의 점검 파라미터이다. 바꾸는 방법은 [항목과 플러그인 추가](extending.md)에 있다.
- 토큰과 길이가 같은 임의 값은 암호문이어도 `취약` 이 될 수 있다. 앱이 암호화한 값이면 키를 보관한 곳을 확인하고 판정을 바꾼다.
- 요약의 `해독 불가 인코딩 값 N개 별도` 는 내용을 알 수 없어 판정에서 뺀 값의 수이다. 용도와 암호화 여부를 소스나 후킹으로 확인한다.
- 공용 폴더(`Download` 등)에 있는 파일은 어느 앱이 만들었는지 구분할 수 없어 직접 확인한다.
- 증적과 `state.json` 에는 찾은 값이 원문으로 남는다([보안과 한계](security.md)).

점검마다 읽는 범위와 판정 규칙은 [점검 항목과 표준](checks.md)과 [설계 문서 5절](../../SPEC.md#5-플러그인-api-와-로스터)에 있다.

## iOS

iOS 절차는 실제 iPhone 에서 아직 확인하지 못했다.

### 연결과 신뢰

1. 잠금을 푼 iPhone 을 USB 로 연결하고 `이 컴퓨터를 신뢰` 창에서 신뢰를 고른다.
2. `xraygun devices` 로 UDID 와 상태를 확인한다. 두 대 이상이면 `--use` 로 고른다. UDID 를 지정하지 않으면 USB 로 연결한 기기만 쓴다.
3. 대상 앱의 번들 ID 를 확인해 `target.package` 에 적는다.

```bash
ideviceinstaller list --user            # 설치된 앱 목록 (1.2.0 이상)
ideviceinstaller -l                     # 설치된 앱 목록 (1.1.x)
```

Windows 에서는 iTunes 또는 Apple Devices 앱이 있어야 iPhone 을 찾는다. 앱 목록, 시스템 로그, 화면 캡처에 쓰는 `libimobiledevice` 는 공식 Windows 배포본이 없으므로 이 점검은 macOS, Linux, WSL2 에서 한다. 후킹과 SSH 저장소 읽기는 Windows 에서도 쓸 수 있다.

로그를 찾지 못하면 `target.extra.process` 에 앱의 실행 파일 이름(`CFBundleExecutable`)을 적는다.

### 탈옥 여부에 따른 점검 범위

| 점검 | 비탈옥 기기 | 탈옥 기기 |
|---|---|---|
| 기기 정보, 설치 앱 목록 | 가능 | 가능 |
| 시스템 로그 | 가능 | 가능 |
| 화면 캡처 | iOS 16 이하 가능, 17 이상은 직접 캡처 | 같음 |
| 정적 분석 | 복호화된 IPA 또는 `.app` 필요 | 같음 |
| 탈옥 탐지 | 불가, `확인필요` 로 남음 | 자료를 모으고 판정은 점검자가 함 |
| 앱 저장소 | 불가, 항목의 확인 방법에 따라 직접 점검 | SSH 계정 등록 또는 덤프 |
| Keychain | 불가 | `xraygun dump keychain` |
| 프록시 CA 신뢰 | 설정 화면에서 확인하고 세션에 직접 기록 | `xraygun ca check --ssh` |
| 후킹 | 불가 | 가능 |

SSH 계정을 등록하면 도구가 앱이 저장한 파일을 바로 읽는다. 등록과 삭제 방법은 [덤프와 iPhone 접속](dump.md)에 있다.

### 시스템 로그와 화면 캡처

iOS 는 로그의 값을 `<private>` 로 가릴 수 있다. 가려진 값만 나오면 노출로 세지 않고 `확인필요` 로 둔다. Apple 의 로깅 프로파일을 설치하면 값이 보인다. 점검이 끝나면 설정 > 일반 > VPN 및 기기 관리에서 그 프로파일을 제거한다.

화면 캡처는 버전에 따라 방법이 다르다.

- iOS 16 이하: 개발자 디스크 이미지를 마운트해야 한다(`ideviceimagemounter`).
- iOS 17 이상: 도구가 캡처하지 못하고 `확인필요` 로 한 번 기록한다. 기기에서 직접 캡처하거나 [pymobiledevice3](https://github.com/doronz88/pymobiledevice3) 를 쓴다. 파일은 증적 폴더의 `screenshots/` 에 두고 비고에 경로를 적는다.

```bash
sudo pymobiledevice3 remote tunneld                     # 켜 둔 채 다른 터미널에서 이어서 실행
pymobiledevice3 mounter auto-mount                      # 필요할 때만
pymobiledevice3 developer dvt screenshot screen.png
```

### Frida 설치 (탈옥 기기)

탈옥한 iOS 15에서 17까지 쓸 수 있다. 기기의 패키지 관리자에 `https://build.frida.re` 저장소를 추가하고 PC 의 `frida` 와 같은 버전의 Frida 패키지를 설치한다. 지울 때도 패키지 관리자에서 Frida 패키지와 저장소를 제거한다. 부착할 프로세스를 고르려면 `target.extra.process` 에 이름이나 pid 를 적는다.

### 프록시와 CA

iOS 는 명령으로 설정할 수 없다. `xraygun proxy guide --ios` 가 지금 PC 의 주소를 넣은 절차를 보여 준다. `proxy set`, `ca push`, `ca install` 같은 명령은 iOS 프로젝트에서 거부된다.

PC 의 프록시는 LAN 주소에서 기다려야 한다. 기본값 `127.0.0.1:8080` 에는 iPhone 이 접속할 수 없으므로 프록시와 `traffic.proxy_listen` 을 LAN 주소로 바꾼다.

1. 설정 > Wi-Fi > (i) > 프록시 구성 > 수동에 PC 의 LAN 주소와 포트를 넣는다. 그 Wi-Fi 에만 적용되고 셀룰러 통신에는 적용되지 않는다.
2. Safari 로 CA 를 받는다. mitmproxy 는 `http://mitm.it`, Burp Suite 는 `http://burpsuite`, Caido 는 `http://<PC 주소>:8080/ca.crt` 이다.
3. 설정 > 일반 > VPN 및 기기 관리에서 받은 프로파일을 설치한다.
4. 설정 > 일반 > 정보 > 인증서 신뢰 설정에서 루트 인증서 전체 신뢰를 켠다.
5. 신뢰 상태를 캡처 세션에 기록한다. 탈옥 기기는 도구가 확인하고, 그 밖에는 화면에서 본 상태를 직접 적는다.

```bash
xraygun ca check --ssh root@192.168.0.20                # 탈옥 기기: 신뢰 상태를 읽어 판정
xraygun flows session update --ca-trust system          # 직접 기록. 전체 신뢰를 껐으면 none
```

`ca check --ssh` 는 공개 키로만 로그인하고, 등록되지 않은 호스트 키는 거부한다. 먼저 `ssh root@192.168.0.20` 으로 한 번 접속해 호스트 키를 등록한다. `xraygun ssh add` 로 등록한 계정은 쓰지 않는다.

되돌릴 때는 프록시 구성을 `끔` 으로 바꾸고, 인증서 신뢰 설정을 끈 다음, VPN 및 기기 관리에서 프로파일을 제거한다.

Wi-Fi 를 쓸 수 없는 탈옥 기기는 USB 로 연결할 수 있다. 아래 두 명령을 각각 다른 터미널에서 켜 두고 기기의 Wi-Fi 프록시를 `127.0.0.1:8080` 으로 지정한다. `iproxy` 는 Debian 과 Ubuntu 에서 `libusbmuxd-tools` 패키지에 들어 있다.

```bash
iproxy 2222 22
ssh -R 8080:localhost:8080 mobile@localhost -p 2222
```

SSL Kill Switch 처럼 인증서 검증을 끄는 도구를 켰다면 `xraygun flows session start --tweak ssl-kill-switch` 로 세션에 적는다. 적지 않으면 피닝이 없는 앱으로 잘못 판정할 수 있다. 캡처가 끝나면 그 도구를 끈다.

### IPA 준비

정적 분석에는 복호화된 IPA 를 `target.ipa` 에, 또는 압축을 푼 `.app` 폴더를 `target.app_dir` 에 적는다.

- 개발팀에서 Xcode 로 내보낸 IPA(Development, Ad Hoc, Enterprise)를 받는 방법이 가장 간단하다.
- App Store 에서 받은 앱은 암호화되어 있어 실행 파일 점검이 `확인필요` 로 남는다. 탈옥 기기에서 frida-ios-dump 같은 도구로 복호화한 IPA 를 만든다.
- 실행 파일만 필요하면 `xraygun dump module` 로 저장할 수 있다([덤프와 iPhone 접속](dump.md)).

## 점검 뒤 되돌리기

먼저 `xraygun serve` 를 끄고, 증적 폴더를 지우기 전에 실행한다. 설정하지 않은 것은 건너뛴다.

Android:

```bash
xraygun proxy clear                         # 원래 프록시가 있던 기기는 xraygun proxy restore
xraygun ca uninstall                        # 시스템 저장소에 설치한 CA 해제
adb shell "su -c 'killall frida-server'"
adb shell "rm -f /data/local/tmp/frida-server /data/local/tmp/c8750f0d.0 /sdcard/Download/mitmproxy-ca.cer"
xraygun proxy status                        # 남은 프록시와 adb reverse 확인
```

`c8750f0d.0` 과 `mitmproxy-ca.cer` 는 mitmproxy 를 쓸 때의 이름이다. 다른 프록시는 `xraygun ca hash 파일` 이 출력한 해시와 `burp-ca.cer`, `caido-ca.cer` 로 바꾼다. 이 두 파일은 `ca push` 를 실행했을 때만 남는다.

직접 되돌릴 것:

| 바꾼 것 | Android | iOS |
|---|---|---|
| 프록시 CA | 신뢰할 수 있는 자격증명의 사용자 탭에서 삭제 | 인증서 신뢰 설정을 끄고 프로파일 제거 |
| Wi-Fi 프록시 | 직접 넣었으면 그 네트워크의 설정에서 끔 | 프록시 구성을 `끔` 으로 변경 |
| WireGuard 터널 | 터널을 끄고 삭제 | 같음 |
| 계측 도구 | 루트 관리 앱에서 `Shell` 권한 취소 | Frida 패키지 제거, SSL Kill Switch 끄기 |
| 로깅 프로파일 | 해당 없음 | VPN 및 기기 관리에서 제거 |
| PC 연결 | `USB 디버깅 권한 승인 취소` 를 누르고 USB 디버깅 끄기 | `xraygun ssh remove` 로 등록한 계정 삭제 |

`frida-server` 와 시스템 저장소의 CA 는 재부팅으로도 사라진다. 전역 프록시 설정, 사용자 저장소의 CA, 기기에 복사한 파일은 재부팅해도 남는다.

## 문제 해결

| 증상 | 확인할 것 |
|---|---|
| `프록시 도달 실패: 연결 거부` | PC 의 프록시가 켜져 있는지, 포트와 주소가 맞는지 확인. USB 는 `xraygun proxy set --usb` 를 다시 실행 |
| `프록시 도달 실패: 시간 초과` | Wi-Fi 의 단말 간 차단이나 PC 방화벽 확인, 또는 USB 방식으로 변경 |
| 점검이 끝난 뒤 앱이 인터넷에 연결되지 않음 | `xraygun proxy status` 로 남은 프록시를 확인하고 `xraygun proxy clear` 실행 |
| CA 를 설치했는데 HTTPS 내용이 보이지 않음 | `xraygun ca check` 로 설치된 저장소 확인. 사용자 저장소는 루트 권한이 있어야 보임. 앱이 사용자 저장소를 믿지 않거나 인증서 피닝을 쓰는 경우일 수 있음 |
| `시스템 CA 주입 사전 조건 미충족` | 루트 셸이 있는지 확인하고 `Shell` 권한을 허용 |
| 재부팅 뒤 HTTPS 내용이 보이지 않음 | 시스템 저장소의 CA 가 사라진 상태. `--dry-run` 부터 다시 실행 |
| `frida-server 프로토콜 불일치` | PC 의 `frida` 와 같은 버전의 `frida-server` 로 교체 |
| `frida-server 연결 실패` | 기기에서 루트로 실행했는지 확인. 실행하면 30초 안에 자동으로 다시 연결 |

후킹 오류의 전체 목록은 [후킹 스크립트 작성 안내의 문제 해결](../../HOOKS.md#19-문제-해결)에 있다.
