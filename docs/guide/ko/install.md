# 설치

x-raygun 과 점검에 쓰는 외부 도구를 설치하고, `xraygun doctor` 로 준비 상태를 확인하는 방법을 설명한다. Windows 와 WSL2 에서 쓰는 방법도 있다.

## 기본 설치

Python 3.10 이상이 필요하다.

```bash
git clone https://github.com/g2hsec/x-raygun.git
cd x-raygun
python3 -m venv .venv
. .venv/bin/activate                 # Windows 는 아래 Windows 절의 명령 사용
pip install -e .
xraygun --version                    # xraygun 0.1.0
```

기기나 앱이 없어도 시뮬레이션으로 화면을 볼 수 있다. 실행한 뒤 브라우저에서 `http://127.0.0.1:8765` 를 연다.

```bash
xraygun serve --demo android
```

실제 앱을 점검하려면 아래에서 필요한 패키지와 도구를 설치하고 [기기 준비](devices.md), [설정 파일](configuration.md) 순서로 진행한다.

## 선택 패키지

```bash
pip install -e '.[apk]'               # APK 직접 분석
pip install -e '.[hooks]'             # Frida 후킹과 덤프
pip install -e '.[traffic]'           # .mitm 파일 직접 가져오기
pip install -e '.[dev]'               # 시험 실행
pipx install --python 3.12 mitmproxy  # 실시간 트래픽 수집용 mitmdump (별도 환경)
```

| 묶음 | 설치하는 것 | 참고 |
|---|---|---|
| `apk` | androguard 4.1 이상 | APK 에서 `AndroidManifest.xml` 을 직접 읽는다. apktool 로 푼 매니페스트를 설정에 지정하면 없어도 된다 |
| `hooks` | frida 17.26 이상, 18 미만 | 기기의 `frida-server` 와 버전이 같아야 한다 |
| `traffic` | mitmproxy 12 | Python 3.12 이상에서만 설치된다 |
| `dev` | pytest, starlette 1.7 이상 | 도구를 고칠 때만 필요하다 |

- `mitmdump` 는 프로젝트의 가상환경이 아니라 pipx 나 별도 가상환경에 설치한다. Python 3.12 이상이 필요하다.
- Python 3.10, 3.11 에서는 `.mitm` 파일을 직접 가져올 수 없다. 별도 환경의 `mitmdump` 로 재생하거나 HAR 로 내보내 가져온다. 방법은 [트래픽과 프록시](traffic.md)에 있다.
- `frida-tools` 는 필요 없다. 설치하면 `websockets` 가 14 미만으로 고정되므로, 쓰려면 별도 가상환경에 설치한다.

## 외부 도구

점검할 플랫폼에 필요한 도구만 설치하고 `PATH` 에 등록한다.

### Android

| 도구 | 용도 | 없을 때 |
|---|---|---|
| `adb` (SDK Platform-Tools) | 기기 연결, 기기 점검, `xraygun pull` | 기기 점검 불가 |
| `apktool` (Java 11 이상) | APK 의 매니페스트와 `res/xml` 풀기 | jadx 출력이나 androguard 로 대신함. androguard 는 `res/xml` 규칙 파일을 읽지 못함 |
| `jadx` (Java 11 이상) | APK 의 Java 소스 복원 | 소스 점검과 시크릿 점검의 입력을 만들 수 없음 |
| `apksigner` (SDK Build-Tools, 선택) | `xraygun pull` 때 서명자 지문 기록 | 서명자 정보 없이 기록 |

### iOS

| 도구 | 용도 | 없을 때 |
|---|---|---|
| `idevice_id`, `ideviceinfo` (libimobiledevice) | 기기 식별과 정보 | 연결 확인과 기본 정보(이름, 모델, 버전)는 usbmuxd 로 읽음 |
| `idevicesyslog`, `idevicescreenshot` (libimobiledevice) | 시스템 로그, 스크린샷 | 로그 점검과 스크린샷 불가 |
| `ideviceinstaller` (1.1.x 또는 1.2.0 이상) | 설치된 앱 목록 | 기기 정보와 탈옥 탐지 점검이 `확인필요` 또는 오류 |
| `pymobiledevice3` (선택) | iOS 17 이상 스크린샷. 직접 실행 | 기기에서 직접 캡처 |
| `ssh`, `scp`, `ssh-keyscan` (OpenSSH, 선택) | 탈옥 기기의 [저장소 읽기](dump.md#탈옥-iphone-에-ssh-로-접속), `xraygun ca check --ssh` | 저장소는 덤프로 확인, 인증서 신뢰 상태는 기기 화면에서 확인해 기록 |

`idevicescreenshot` 은 iOS 17 이상을 지원하지 않는다. `xraygun ca check --ssh` 는 공개 키 인증만 쓴다.

### 후킹과 트래픽

| 도구 | 용도 | 없을 때 |
|---|---|---|
| `frida-server` (기기에 설치) | 후킹과 [프리다 덤프](dump.md). 루팅한 Android 10–15, 탈옥한 iOS 15–17 | 후킹 상태 `분리됨`, 후킹 점검 `미점검` |
| `mitmdump` (mitmproxy 12) | 실시간 트래픽 수집, `.mitm` 재생 | 실시간 수집 불가. 파일 가져오기는 가능 |
| Burp Suite 2025 와 전송 확장 | Burp 트래픽 실시간 수집. JDK 21 과 Gradle 8 로 빌드 | Save items XML 파일로 가져오기 |
| `node` 20.6 이상 | Caido 전달 플러그인 빌드 | Caido 내보내기 파일로 가져오기 |

- `frida-server` 는 PC 의 `frida` 와 같은 버전을 쓴다. 설치 방법은 [기기 준비](devices.md)에 있다.
- 빌드와 설정: [Burp 전송 확장](../../../contrib/burp-xraygun-forwarder/README.md), [Caido 전달 플러그인](../../../contrib/caido-xraygun-forwarder/README.md).

### 운영체제별 설치 명령

```bash
# Debian, Ubuntu
sudo apt install adb apktool libimobiledevice-utils ideviceinstaller
# jadx: https://github.com/skylot/jadx/releases 의 zip 을 풀고 bin 폴더를 PATH 에 추가
# apksigner: Android SDK 의 build-tools/<버전> 폴더를 PATH 에 추가

# macOS (Homebrew)
brew install --cask android-platform-tools
brew install apktool jadx libimobiledevice ideviceinstaller
```

### 프록시 CA 파일

`traffic.ca_file` 설정과 `xraygun ca` 명령에 지정할 파일은 프록시마다 다르다.

| 프록시 | 파일 | 기기에서 내려받는 주소 |
|---|---|---|
| mitmproxy | 홈 폴더의 `.mitmproxy/mitmproxy-ca-cert.pem` (생략하면 이 파일) | `http://mitm.it` |
| Burp Suite | Proxy 설정에서 내보낸 `cacert.der` | `http://burpsuite` |
| Caido | 내려받은 `ca.crt` | `http://<호스트>:8080/ca.crt` |

## 설치 확인

```bash
xraygun doctor                       # 도구와 연결된 기기
xraygun doctor -p xraygun.yaml       # 프로젝트의 기기, 후킹, 프록시까지
xraygun doctor --demo ios            # 시뮬레이션 프로젝트
```

구성 요소마다 용도, 플랫폼, 상태(`설치`, `미설치`, `연결됨`, `미연결`)를 표로 보여 주고, 아래에 연결된 기기와 조치 방법을 적는다.

- `미설치` 가 있어도 점검할 플랫폼에 필요한 것만 설치하면 된다.
- 설정에서 후킹이나 트래픽을 켜지 않으면 관련 행은 `비활성` 으로 나온다. 설치 문제가 아니다.
- 프로젝트를 지정하면 기기 연결과 사용자, `frida-server` 의 버전 일치, 트래픽 수신 상태도 확인한다. Android 는 기기 프록시와 프록시 CA 까지 확인한다.
- 다른 프로그램에서 쓰려면 `--json` 을 붙인다. 출력 예는 [명령](commands.md)에 있다.

## Windows

### 지원 범위

| 작업 | Windows |
|---|---|
| Android 점검 | 지원 |
| iOS 정적 점검 (IPA, `.app`) | 지원 |
| iOS 연결 확인, 후킹, 덤프, USB 를 통한 SSH 접속 | 지원. iTunes 또는 Apple Devices 앱 필요 |
| iOS 시스템 로그, 스크린샷, 설치된 앱 목록 | 미지원. WSL2, macOS, Linux 에서 실행 |

libimobiledevice 는 공식 Windows 배포본이 없다. 다른 곳에서 만든 빌드가 `PATH` 에 있으면 실행은 하지만 결과를 보증하지 않는다.

### PowerShell 로 설치

저장소를 받은 폴더에서 실행한다. 도구의 폴더는 설치한 위치에 맞게 바꾸고, Java 11 이상도 `PATH` 에 등록한다.

```powershell
py -3.13 -m venv .venv
Set-ExecutionPolicy -Scope Process Bypass        # 현재 창에서만 스크립트 실행 허용
.\.venv\Scripts\Activate.ps1
pip install -e '.[apk,hooks]'
$env:PYTHONUTF8 = "1"                            # 계속 쓰려면 setx PYTHONUTF8 1
$env:Path += ";C:\platform-tools;C:\apktool;C:\jadx\bin"
adb start-server
xraygun doctor
```

`mitmdump` 는 mitmproxy.org 의 설치 프로그램이나 위의 pipx 명령으로 설치한다.

### 사용할 때 주의할 점

- `xraygun` 명령을 찾지 못하면 저장소 폴더에서 가상환경을 켠다. 켜지 않고 실행하려면 `.\.venv\Scripts\python.exe -m xraygun` 을 쓴다.
- 디컴파일 결과처럼 점검 대상이 든 폴더 안에서 명령을 실행하지 않는다. Windows 는 현재 폴더의 실행 파일을 `PATH` 보다 먼저 찾는다.
- APK 와 출력 폴더의 경로에 공백, `&`, `^`, `%`, 느낌표를 쓰지 않는다. `apktool.bat` 과 `jadx.bat` 이 이 문자를 다르게 해석한다.
- `xraygun.yaml` 의 경로는 `'C:\work\app.apk'` 처럼 작은따옴표로 감싸거나 `C:/work/app.apk` 로 적는다. 큰따옴표 안의 `\w` 는 YAML 오류가 된다.
- 비고에 `$` 가 있으면 작은따옴표로 감싼다. 큰따옴표 안에서는 PowerShell 변수로 바뀐다.
- 보고서는 리다이렉션 대신 `xraygun report -o report.md` 로 저장한다. PowerShell 5.1 의 `Tee-Object` 는 UTF-16 으로 저장한다.
- 터미널 화면(`xraygun start`, `xraygun tui`)은 Windows Terminal 에서 실행한다. PowerShell ISE 는 지원하지 않는다.

## WSL2 에서 기기 연결

Windows PC 에서 iOS 시스템 로그, 스크린샷, 앱 목록까지 점검하려면 usbipd-win 으로 USB 기기를 WSL2 에 넘긴다. `bind` 는 관리자 PowerShell 에서 한 번만, `attach` 는 기기를 다시 연결할 때마다 실행한다.

```powershell
winget install usbipd
usbipd list                                      # 기기의 BUSID 확인
usbipd bind --busid <BUSID>
usbipd attach --wsl --busid <BUSID>
```

WSL2 의 Ubuntu 에서 도구를 설치하고 서버를 실행한다. x-raygun 도 WSL2 안에 따로 설치한다.

```bash
sudo apt install adb apktool libimobiledevice-utils ideviceinstaller usbmuxd
adb devices                                      # 기기에서 USB 디버깅을 다시 허용
xraygun serve -p xraygun.yaml                    # Windows 브라우저에서 http://127.0.0.1:8765 접속
```

- 서버 주소는 기본값 `127.0.0.1` 을 그대로 둔다. Windows 브라우저에서 바로 접속된다.
- iOS 는 기기의 신뢰 승인이 필요하고, 스크린샷에는 개발자 디스크 이미지도 필요하다. [기기 준비](devices.md)를 본다.
- Android 기기를 넘기지 않고 쓰려면 Windows 에서 `adb kill-server` 뒤에 `adb -a nodaemon server start` 를 실행해 두고 WSL2 에 환경 변수 `ADB_SERVER_SOCKET=tcp:<Windows IP>:5037` 을 지정한다. 양쪽 adb 버전이 같아야 한다. `-a` 는 다른 PC 의 접속도 받으므로 믿을 수 있는 네트워크에서만 쓴다.

## 기기를 연결한 PC 와 조작하는 PC 를 나누기

기기는 Linux 나 macOS 에 연결하고 Windows 에서 조작할 수 있다. 조작하는 PC 에는 adb 와 libimobiledevice 가 없어도 된다. 기기를 연결한 PC 에서 SSH 서버와 `xraygun serve` 를 먼저 실행한다.

```powershell
ssh -N -L 8765:127.0.0.1:8765 user@engine-host   # 이 창은 열어 두고 다음 명령은 새 창에서 실행
xraygun status --server http://127.0.0.1:8765
```

- 브라우저에서는 `http://127.0.0.1:8765` 를 연다. `tui`, `status`, `store`, `report` 처럼 실행 중인 서버에 접속하는 명령은 `--server` 로 주소를 받는다. 기본값이 `http://127.0.0.1:8765` 이므로 같은 포트를 쓰면 생략해도 된다.
- 서버를 `--host 0.0.0.0` 으로 열지 말고 SSH 로 연결한다. 이유는 [보안과 한계](security.md)에 있다.

## 문제 해결

| 표시 | 할 일 |
|---|---|
| `포트 사용 중: …` | `--port` 로 다른 포트를 지정하거나 먼저 실행한 x-raygun 을 종료 |
| `오류: 상태 파일을 읽지 못함: …` | 파일을 연 프로그램(편집기, 백신, 동기화)을 닫고 다시 시작 |
| `오류: 트래픽 기록 파일을 읽지 못함: …` | 위와 같음 |
| `상태 파일 저장 실패 (…)` | 파일 잠금과 쓰기 권한 확인. 실행은 계속되고 다음 저장 때 다시 시도 |

- 상태 파일(기본 `.xraygun/state.json`)이나 트래픽 기록을 읽지 못하면 저장된 판정을 덮어쓰지 않도록 시작을 멈추고 종료 코드 1 로 끝난다.
- 손상된 상태 파일은 `state.json.<시각>.bak` 으로 남기고 저장된 판정 없이 시작한다. 손상된 트래픽 기록도 사본을 남긴다.
