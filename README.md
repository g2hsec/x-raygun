# x-raygun

[English](README.en.md) | 한국어

모바일 앱(Android, iOS) 취약점 점검 도구. 앱의 코드와 설정을 분석하고, 앱을 쓰는 동안 저장된 값, 로그, 함수 호출, 통신을 읽어 OWASP MASVS 항목별로 판정한다. 찾은 근거와 고치는 방법도 보여 준다.

![저장소 화면](docs/screenshots/dashboard-stores.png)

> 점검 권한이 있는 앱과 기기에만 사용한다. 화면·보고서·증적에는 비밀번호와 개인정보가 원문으로 남는다. 대시보드에는 로그인이 없으므로 기본 주소 `127.0.0.1` 로만 연다.

## 기능

- **저장소**: SharedPreferences, DataStore, SQLite, Keychain, 로그, WebView, 외부 저장소 등 Android 14곳과 iOS 12곳의 값을 DB 표로 표시하고 바뀐 값을 계속 확인. Keystore 는 키의 속성만, 암호화된 DB 는 파일 정보만 표시
- **취약점**: 항목마다 무슨 문제인지, 왜 위험한지, 찾은 근거, 고치는 방법을 설명
- **수동 점검표**: 도구가 확실하게 판정할 수 없는 항목을 확인 방법과 함께 따로 모음
- **후킹**: 내장 Frida 스크립트 59개로 앱의 함수 호출을 기록. 직접 만든 스크립트는 `hooks/` 에 넣으면 자동 적용
- **트래픽**: mitmproxy, Burp Suite, Caido 와 실시간 연동, HAR 등 파일 가져오기
- **덤프**: 앱 데이터 폴더, 메모리, DEX, 네이티브 모듈, iOS Keychain
- **화면**: 웹 대시보드, 터미널 화면(TUI), 명령행이 같은 결과를 공유. 보고서는 Markdown 과 JSON

## 점검 범위

| 표준 | 대응 |
|---|---|
| OWASP MASVS v2.1.0 | 컨트롤 24개 전부 |
| OWASP MASWE v1.0.0 | 약점 78개 전부 |
| OWASP Mobile Top 10 2024 | M1–M10 전부 |

점검 항목은 98개이다. 이 가운데 65개는 서버나 앱의 업무를 알아야 하는 등 도구가 판정할 수 없어 수동 점검표에 둔다. 구분은 [점검 항목과 표준](docs/guide/ko/checks.md)에 있다.

## 설치

Python 3.10 이상이 필요하다.

```bash
git clone https://github.com/g2hsec/x-raygun.git
cd x-raygun
python3 -m venv .venv             # Windows: py -m venv .venv
. .venv/bin/activate              # Windows PowerShell: Set-ExecutionPolicy -Scope Process Bypass; .\.venv\Scripts\Activate.ps1
pip install -e '.[apk,hooks]'
xraygun --version
```

점검할 기기에 필요한 도구를 따로 설치한다. 방법은 [설치](docs/guide/ko/install.md)와 [기기 준비](docs/guide/ko/devices.md)에 있다.

| 도구 | 쓰는 곳 |
|---|---|
| `adb` | Android 기기 연결 (필수) |
| `jadx`, `apktool` | Android 앱 코드와 설정 분석 (Java 11 이상 필요) |
| `libimobiledevice`, `ideviceinstaller` | iOS 의 로그, 스크린샷, 앱 목록 (macOS, Linux) |
| `frida-server` | 후킹과 메모리 덤프. 루팅·탈옥 기기에 PC 의 `frida` 와 같은 버전을 설치 |
| `mitmproxy`, Burp Suite, Caido 중 하나 | 트래픽 분석 |

## 빠른 시작

기기가 없으면 시뮬레이션을 실행하고 브라우저에서 `http://127.0.0.1:8765` 를 연다.

```bash
xraygun serve --demo android
```

실제 Android 앱을 점검하는 순서. 저장된 값을 읽으려면 루팅한 기기나 디버그 빌드 앱이 필요하다.

```bash
xraygun init                      # 설정 파일 xraygun.yaml 생성
xraygun doctor                    # 도구와 기기 연결 확인
xraygun pull --list               # 설치된 앱 목록. 고른 앱을 설정의 target.package 에 적음
xraygun pull --decompile --update # APK 추출과 디컴파일, 설정에 경로 기록
xraygun serve                     # 점검 시작, http://127.0.0.1:8765
```

서버를 켠 채 앱에서 로그인, 결제 같은 기능을 쓰면 저장된 값과 판정이 저절로 갱신된다. [후킹](docs/guide/ko/hooks.md)과 [트래픽](docs/guide/ko/traffic.md)은 설정에서 켜야 동작한다. iOS 는 위의 기기 준비를 본다.

## 명령

옵션은 `xraygun <명령> --help`, 출력 예시는 [명령](docs/guide/ko/commands.md)에서 본다. 결과를 보거나 판정하는 명령은 서버를 켜 둔 채 다른 터미널에서 실행한다.

| 명령 | 하는 일 |
|---|---|
| `xraygun serve` | 점검 서버와 웹 대시보드 실행 |
| `xraygun start` | 서버와 터미널 화면을 한 번에 실행 |
| `xraygun tui` | 실행 중인 서버에 터미널 화면으로 접속 |
| `xraygun status` | 결과 요약 |
| `xraygun store --all` | 모든 저장소의 값 |
| `xraygun vulns` | 취약점 목록 |
| `xraygun vuln STORAGE-01` | 항목 하나의 설명, 근거, 고치는 방법 |
| `xraygun manual` | 수동 점검표와 확인 방법 |
| `xraygun set CODE-04 pass --note "확인 내용"` | 직접 확인한 결과 저장 |
| `xraygun values add --mark` | 민감한 값 등록. 저장소, 로그, 통신의 같은 값을 취약으로 판정 |
| `xraygun hooks list` | 후킹 스크립트 목록 |
| `xraygun flows import capture.har` | 저장한 트래픽 가져오기 |
| `xraygun proxy set --usb 8080` | Android 기기 프록시 설정. 끝나면 `xraygun proxy clear` 로 해제 |
| `xraygun dump files` | 앱 데이터 폴더 덤프 |
| `xraygun ssh add iphone --user mobile` | 탈옥 iPhone 접속 계정 등록 |
| `xraygun report -o report.md` | 보고서 저장 |

## 화면

| 취약점 | 수동 점검표 |
|---|---|
| ![취약점](docs/screenshots/dashboard-vuln.png) | ![수동 점검표](docs/screenshots/dashboard-checklist.png) |

| 터미널 화면 | 명령행 |
|---|---|
| ![터미널 화면](docs/screenshots/tui-values.png) | ![명령행](docs/screenshots/cli-vuln.png) |

## 알아 둘 점

- 도구는 민감한 값의 일부만 찾아 표시한다. 규칙을 모르고 만든 표본에서 53%, 앱에 입력한 시험 값을 등록하면 71% 를 찾았다. 표시가 없는 값도 직접 확인한다.
- `양호` 는 확실한 근거가 있을 때만 나온다. 그렇지 않으면 `확인필요` 로 남는다.
- Android 15 루팅 기기 한 대에서 확인했다. 다른 Android 버전, iOS 실기기, 실제 Burp Suite 와 Caido 연동은 확인하지 못했다.
- 그 밖의 한계는 [보안과 한계](docs/guide/ko/security.md)에 있다.

## 문서

| 문서 | 내용 |
|---|---|
| [가이드](docs/guide/ko/README.md) | 설치부터 보고서까지 전체 사용 안내 |
| [점검 항목 목록](docs/CHECKLIST.md) | 항목마다 표준 번호와 자동 점검 |
| [후킹 스크립트 작성](docs/HOOKS.md) | 머리말, `xr.*` 도우미, 예제 |
| [설계](docs/SPEC.md) | 구조, API, 판정 규칙 |

## 개발

```bash
pip install -e '.[apk,hooks,dev]'
pytest -q -p no:cacheprovider
```

[구조와 개발](docs/guide/ko/development.md), [항목과 플러그인 추가](docs/guide/ko/extending.md)를 참고한다. 풀 리퀘스트를 올리기 전에 [CONTRIBUTING.md](CONTRIBUTING.md)를, 보안 문제를 알릴 때는 [SECURITY.md](SECURITY.md)를 읽는다.

## 라이선스

코드는 [Apache License 2.0](LICENSE)을 따른다. 체크리스트와 표준 자료는 OWASP MAS 자료를 바탕으로 만들어 CC BY-SA 4.0 을 따르고, 함께 들어 있는 외부 코드도 원래 라이선스를 유지한다. 해당 파일은 [NOTICE](NOTICE)에 있다.
