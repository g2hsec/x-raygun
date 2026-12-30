# 덤프와 iPhone 접속

앱이 기기와 메모리에 남긴 데이터를 PC 로 복사하는 방법과, 탈옥한 iPhone 에 SSH 로 접속해 앱의 파일을 바로 읽는 방법을 설명한다.

## 덤프

덤프는 두 가지이다.

- 전체 덤프: 앱이 기기에 저장한 파일, 곧 앱 데이터 폴더를 그대로 복사한다. Android 에서는 Frida 가 필요 없다.
- 프리다 덤프: 실행 중인 앱에서 메모리, DEX, 네이티브 모듈, iOS Keychain 을 꺼낸다. 기기에서 `frida-server` 가 실행 중이어야 한다.

| 구분 | 종류 | 가져오는 것 | 필요한 것 |
|---|---|---|---|
| 전체 덤프 | `files` | 설정, DB, 파일, 캐시 | Android: 루팅한 기기 또는 디버그 앱. iOS: 탈옥한 기기, Frida, 실행 중인 앱 |
| 프리다 덤프 | `memory` | 메모리에 남은 비밀번호, 토큰, 키 | Frida, 실행 중인 앱 |
| 프리다 덤프 | `dex` | 메모리에 올라온 실행 코드 (Android) | Frida, 실행 중인 앱 |
| 프리다 덤프 | `module` | 앱이 불러온 네이티브 모듈. iOS 는 복호화된 실행 파일 | Frida, 실행 중인 앱 |
| 프리다 덤프 | `keychain` | Keychain 항목과 접근 가능 시점 (iOS) | Frida, 실행 중인 앱 |

Frida 를 쓰려면 루팅하거나 탈옥한 기기에 [`frida-server`](devices.md#frida-server-설치)를, PC 에 같은 버전의 [`frida` 패키지](install.md#선택-패키지)를 설치한다.

### 실행

프리다 덤프는 앱을 화면에 띄운 뒤 실행한다. 화면이 꺼졌거나 앱이 뒤로 가 있으면 Android 가 앱을 멈춰 덤프가 실패한다.

```bash
xraygun dump -p xraygun.yaml                               # 쓸 수 있는 종류와 최근 결과
xraygun dump files -p xraygun.yaml                         # 앱 데이터 폴더. Android 외부 저장소까지는 --external
xraygun dump memory -p xraygun.yaml --search 'Test-1234'   # 메모리에 남은 값 찾기. 바이트는 --hex, 등록한 시험 값은 --markers
xraygun dump memory -p xraygun.yaml --save                 # 쓰기 가능한 메모리를 파일로 저장
xraygun dump dex -p xraygun.yaml                           # 헤더가 지워진 DEX 까지 찾으려면 --deep
xraygun dump module 'libapp*.so' -p xraygun.yaml           # 이름을 생략하면 앱이 배포한 모듈 전체
xraygun dump keychain -p xraygun.yaml
```

- 대시보드와 터미널 화면의 `덤프` 탭에서도 종류와 옵션을 골라 실행한다. 대시보드는 `덤프 시작` 과 `중단` 버튼을, 터미널 화면은 `d` 키를 쓴다. 한 번에 하나만 실행하며, 중단해도 그때까지 저장한 파일은 남는다.
- 시뮬레이션(`--demo`)에서는 실행할 수 없다.
- 프리다 덤프는 프로세스 하나에서 꺼낸다. 앱의 다른 프로세스는 `미수집` 에 이름이 나오므로 `--process` 로 지정해 따로 실행한다.
- 저장 상한(`--max-mb`) 같은 나머지 옵션은 [HOOKS.md 21절](../../HOOKS.md#21-앱-파일메모리-덤프-xraygun-dump)에 있다.

### 결과

- 설정 파일의 `target.evidence_dir`(기본 `.xraygun/evidence`) 아래 `dump/<시각>_<종류>/` 에 저장한다. `manifest.json` 에 파일별 기기 경로, SHA-256, 저장하지 못한 대상과 이유가 있다. `미수집`(대시보드에서는 `가져오지 못한 것`)이 나오면 빠진 내용이 있으므로 이유를 확인한다.
- 덤프 파일에는 비밀번호, 토큰, 개인정보가 원문으로 들어 있고, 찾은 값과 Keychain 값은 화면에도 원문으로 나온다. 대시보드의 `/evidence/` 로는 파일을 제공하지 않는다. 다른 곳에 첨부하지 말고 점검이 끝나면 폴더를 삭제한다.
- `저장소` 탭과 `xraygun store`(실행 중인 서버 필요)는 연결된 기기를 바로 읽고, 읽을 수 없으면 가장 최근의 `files` 덤프를 표로 보여 준다. iOS Keychain 은 가장 최근의 `keychain` 덤프로 보여 준다.
- `keychain` 덤프로 읽은 값은 앱 메모리에 남는다. 이어서 메모리를 검색하려면 앱을 다시 실행한다.
- iOS 덤프는 실제 탈옥 기기에서 확인하지 못했다.

## 탈옥 iPhone 에 SSH 로 접속

덤프를 만들지 않고 기기에 있는 앱의 파일을 바로 읽는다. 기기에는 쓰지 않는다. 계정을 등록하면 `저장소` 탭, 실시간 변경 확인, iOS 저장소 점검이 이 접속을 쓴다. 등록하지 않았거나 접속할 수 없으면 저장한 덤프를 읽는다.

PC 에 OpenSSH 의 `ssh` 와 `ssh-keyscan` 이 필요하다. USB 로 접속하려면 usbmuxd 도 필요하다. Windows 에서는 iTunes 나 Apple Devices 앱을 설치하면 된다.

### 처음 접속하기

```bash
xraygun ssh add iphone --user mobile             # USB 로 연결된 기기. 지문 확인 후 비밀번호 입력
xraygun ssh test iphone -p xraygun.yaml          # 권한, 탈옥 종류, 대상 앱의 폴더 확인
xraygun ssh scan -p xraygun.yaml                 # 저장소를 한 번 읽고 노출된 값을 원문으로 표시
```

- `ssh add` 가 보여 준 지문을 기기에서 확인한 지문과 비교한다. 기기에서 실행할 명령도 함께 나온다.
- 사용자를 생략하면 `root` 이다. rootless 탈옥은 `mobile` 인 경우가 많다.
- 포트는 기본 22 이다. dropbear 를 쓰는 탈옥 도구는 44 나 2222 일 수 있으며 `--port` 로 지정한다.

### 다른 명령

```bash
xraygun ssh add iphone --host 192.168.0.20:22 --key ~/.ssh/id_ed25519   # 네트워크와 개인 키. ssh-agent 는 --agent
xraygun ssh list                                 # 등록한 계정과 지문
xraygun ssh use iphone -p xraygun.yaml           # 계정이 여럿일 때 이 프로젝트가 쓸 계정
xraygun ssh scan -p xraygun.yaml --store ud      # 한 저장소의 모든 행. 값을 끝까지 보려면 --full
xraygun ssh trust iphone                         # 바뀐 호스트 키를 확인하고 다시 등록
xraygun ssh remove iphone                        # 계정, 비밀번호, 호스트 키 삭제
```

비밀번호나 주소를 바꾸려면 같은 이름으로 `ssh add` 를 다시 실행한다. 지정하지 않은 값은 그대로이지만, `--host` 나 `--usb` 를 지정하면서 포트를 생략하면 22 로 바뀐다. 저장한 비밀번호는 다시 묻는다. `ssh use` 로 계정을 바꾸면 실행 중인 서버는 다시 시작해야 적용된다. 대시보드의 `기기` 탭 `iOS SSH` 에서 고르면 바로 적용된다.

### 비밀번호와 호스트 키

- 계정은 `~/.xraygun/ssh_accounts.json` 에 저장한다. 폴더는 환경 변수 `XRAYGUN_HOME` 으로 바꾼다.
- 비밀번호는 Windows 에서는 DPAPI 로 암호화하고, macOS 에서는 로그인 키체인에 둔다. Linux 에서는 암호화하지 않고 본인만 읽을 수 있는 파일에 둔다. 어디에 두었는지는 등록할 때 알려 준다. 저장하지 않고 접속할 때마다 입력하려면 `--no-remember` 를 붙인다.
- 비밀번호는 명령줄에 쓸 수 없고 화면, 로그, API 응답에 나오지 않는다. 입력할 수 없는 환경에서는 `--password -` 로 표준 입력에서 읽는다.
- 호스트 키의 지문이 바뀌면 비밀번호를 보내지 않고 접속을 중단한다. 기기나 SSH 서버를 바꾼 것이 맞으면 `ssh trust` 로 다시 등록한다. 터미널이 아닌 환경에서는 확인한 지문을 `--fingerprint` 로 지정한다.

### 읽는 범위와 한계

- 앱 데이터 폴더, 앱 권한에 적힌 App Group, 앱 확장의 폴더, 기기에 있는 iCloud 사본, 앱의 오류 보고서를 읽는다.
- Keychain 값과 파일 보호 클래스는 읽을 수 없다. `xraygun dump keychain` 과 `xraygun dump files` 를 쓴다.
- 시험용 SSH 서버와 만든 폴더로만 시험했다. 실제 iPhone 에서는 확인하지 못했다.
