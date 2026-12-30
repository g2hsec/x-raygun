# 구조와 개발

코드를 고치거나 기능을 더하려는 사람을 위한 장이다. 프로그램의 구조, 코드의 위치, 시험하는 방법, 바꾼 대상마다 함께 고칠 파일을 설명한다. 점검 항목이나 플러그인을 더하는 방법은 [항목과 플러그인 추가](extending.md)에 있다.

## 개발 환경

```bash
git clone https://github.com/g2hsec/x-raygun.git
cd x-raygun
python -m venv .venv
. .venv/bin/activate                  # Windows PowerShell: Set-ExecutionPolicy -Scope Process Bypass; .\.venv\Scripts\Activate.ps1
pip install -e '.[apk,hooks,dev]'
xraygun serve --demo android          # 기기 없이 시뮬레이션, http://127.0.0.1:8765
```

Python 3.10 이상이 필요하다. mitmproxy 는 Python 3.12 이상의 별도 환경에 설치한다([설치](install.md)).

## 구조

엔진 하나가 모든 상태를 가지고, 화면과 명령은 그 상태를 보여 준다. 어디서 판정을 바꿔도 웹 대시보드, 터미널 화면(TUI), 명령행에 같은 결과가 나온다.

```text
  checklists/*.yaml   checks/*.py       hooks/builtin/*.js   mitmdump, Burp, Caido
        |                 |                     |                     |
        v                 v                     v                     v
  +----------------------------+     +----------------------------------------+
  | Engine                     |<--->| HookService    FlowService             |
  |  상태, 예약, 집계, 저장    |     | StoreService   DumpService             |
  +-------------+--------------+     +----------------------------------------+
                |
      +---------+----------+
      v                    v
  REST + WebSocket     InProcessClient
  (serve, start)       (start)
      |                    |
      v                    v
  웹, TUI, 명령행      TUI
```

| 부분 | 하는 일 |
|---|---|
| 엔진 | 점검을 예약하고 실행한 뒤 항목별 판정을 집계. 기기 연결과 입력 파일의 변경을 감시하고 상태를 `.xraygun/state.json` 에 저장 |
| 후킹 서비스 | Frida 로 앱에 연결해 스크립트를 적용하고 관측을 받음 |
| 트래픽 서비스 | 프록시와 파일에서 온 요청을 받아 저장하고, 앱이 보낸 요청인지 구분 |
| 저장소 서비스 | 앱이 저장한 파일과 DB 를 읽어 표로 만들고 바뀐 값을 확인 |
| 덤프 서비스 | 화면에서 시작한 덤프를 실행 |

명령은 실행 방식에 따라 나뉜다.

| 방식 | 명령 |
|---|---|
| 서버 실행 | `serve`, `start`(서버와 TUI 를 한 프로세스에서 실행) |
| 실행 중인 서버에 접속 | `tui`, `watch`, `status`, `vulns`, `vuln`, `store`, `manual`, `set`, `note`, `run`, `report` |
| 서버 없이 실행 | `init`, `pull`, `doctor`, `devices`, `items`, `checks`, `checklists`, `standards`, `proxy`, `ca`, `dump`, `ssh` |
| 둘 다 | `hooks`, `flows`, `values` |

데이터 모델, API, 판정 규칙의 자세한 설계는 [설계 문서](../../SPEC.md)에, 후킹 스크립트의 규약은 [후킹 문서](../../HOOKS.md)에 있다.

## 코드의 위치

`tests/` 의 파일 이름은 앞의 `test_` 와 `.py` 를 빼고 적었다.

| 부분 | 코드 | 시험 |
|---|---|---|
| 엔진과 판정 집계 | `xraygun/engine.py`, `xraygun/models.py` | `core_engine`, `verdict_fixes_restart`, `stored_traffic` |
| 설정과 체크리스트 | `xraygun/config.py`, `xraygun/checklist.py`, `xraygun/checklists/` | `core_config`, `checklist_patterns`, `checklist_b_patterns` |
| 점검 플러그인 | `xraygun/checks/` | `android_checks`, `ios_checks`, `hook_checks`, `flow_checks` |
| 저장·로그 값의 취약 판정 규칙 | `xraygun/checks/adb.py`, `xraygun/checks/android_storage.py`, `xraygun/hooks/builtin/` 의 `_prelude.js`, `logging_android.js`, `logging_ios.js` | `fp_storage`, `fp_screens`, `fp_source`, `fp_hooks`, `sql_secret_parity` |
| 후킹 | `xraygun/hooks/` | `hooks_*`, `builtin_scripts_android`, `builtin_scripts_ios` |
| 트래픽 | `xraygun/flows/`, `xraygun/proxy_addon.py`, `contrib/` | `flows_*`, `proxy_addon`, `contrib_burp`, `contrib_caido`, `contrib_pycodecs` |
| 연결된 기기, 기기 프록시와 CA | `xraygun/devices.py`, `xraygun/deviceproxy.py`, `xraygun/deviceproxy_ios.py` | `devices`, `deviceproxy`, `deviceproxy_ios` |
| 저장소 | `xraygun/stores/`, `xraygun/known.py` | `stores_*`, `marks`, `known` |
| 탈옥 iPhone 접속과 iOS 저장소 | `xraygun/ssh_*.py`, `xraygun/askpass.py`, `xraygun/cli_ssh.py`, `xraygun/stores/ios_source.py`, `xraygun/checks/ios_storage.py` | `ssh_*`, `stores_ios_ssh`, `ios_storage` |
| 덤프 | `xraygun/dump/` | `dump`, `dump_service` |
| 설명, 근거, 노출된 값, 수동 점검표 | `xraygun/knowledge/`, `xraygun/findings.py`, `xraygun/exposure.py` | `knowledge`, `findings`, `exposure`, `manual_list` |
| 서버 API 와 보고서 | `xraygun/server.py`, `xraygun/report.py` | `core_server`, `api_views`, `core_report` |
| 웹 대시보드 | `xraygun/web/`(탭마다 `js/tabs/*.js` 와 `css/*.css`) | `web_*` |
| TUI | `xraygun/tui/`(탭마다 `views/*.py`) | `tui`, `tui_*` |
| 명령행 | `xraygun/cli.py`, `xraygun/cli_*.py` | `cli`, `cli_views`, `cli_values` |

## 시험

시험은 실제 기기 없이 시뮬레이션과 가짜 도구로 실행한다. PC 에 꽂아 둔 휴대폰을 읽지 않도록 시험하는 동안 `adb` 와 iOS 도구가 있는 폴더를 `PATH` 에서 뺀다. 다만 Linux 의 `/usr/bin` 처럼 `sh` 나 `python3` 도 있는 폴더는 빼지 못한다. `adb` 가 그런 폴더에 있으면 휴대폰을 뽑고 실행한다.

### 시험 실행

```bash
pytest -q -p no:cacheprovider                              # 전체 시험
pytest -q -p no:cacheprovider tests/test_core_engine.py    # 파일 하나
pytest -q -p no:cacheprovider -rs                          # 생략한 시험의 이유까지 표시
ruff check xraygun scripts tests                           # 정적 검사 (ruff 를 설치했을 때)
```

도구가 없는 시험은 실패하지 않고 생략된다. 해당 부분을 고쳤으면 아래 도구를 준비해 실행한다.

| 고친 부분 | 필요한 것 |
|---|---|
| 웹 대시보드 | Chrome 이나 Edge, Node |
| mitmproxy 애드온, `.mitm` 가져오기 | mitmproxy 를 설치한 Python 의 경로를 환경 변수 `XRAYGUN_MITM_PYTHON` 에 지정 |
| 후킹 | `frida` 패키지. 로컬 프로세스에 코드를 넣는 시험을 빼려면 `XRAYGUN_SKIP_REAL_FRIDA=1` |
| Burp 확장 | JDK 21, Gradle 8, Maven Central 접속. 요청 제한(HTTP 429)으로 생략되면 잠시 뒤 다시 실행 |
| Caido 플러그인 | Node 20.6 이상 |

확장은 따로 빌드할 수 있다. 모두 저장소의 맨 위 폴더에서 실행한다.

```bash
python -m xraygun.proxy_addon --selftest             # 애드온 자체 시험. mitmproxy 를 설치한 환경의 Python 으로 실행
gradle -p contrib/burp-xraygun-forwarder test jar    # Burp 확장. 결과는 확장 폴더의 build/libs/
node contrib/caido-xraygun-forwarder/build.mjs       # Caido 플러그인. 결과는 플러그인 폴더의 dist/
python contrib/tools/gen_pycodecs.py --check         # 두 확장이 쓰는 문자 집합 자료의 최신 여부. Linux 에서 실행
```

문자 집합 자료는 Python 의 세부 버전과 운영체제에 따라 달라진다. Windows 에서는 파일이 그대로여도 `갱신 필요` 로 나오므로 Windows 에서 다시 만들지 않는다.

### 알려진 실패

처음에 전체 시험을 한 번 실행해 두고, 코드를 고친 뒤 새로 실패한 시험이 있는지 비교한다.

| 운영체제 | 원인 | 시험 |
|---|---|---|
| Windows | 셸 스크립트로 만든 가짜 도구나 기기용 스크립트를 실행하지 못함 | `ios_checks`, `android_checks`, `deviceproxy`, `adb_demo`, `cli` |
| Windows | 경로 구분 기호와 홈 폴더 표기의 차이 | `p12_cli`, `core_config`, `cli` |
| Windows | 심볼릭 링크를 만들 권한이 없음 | `core_server`, `hooks_protocol` |
| Windows | 파일의 줄바꿈이 CRLF | `ios_checks`, `packaging`, `hooks_scripts`, `flows_store` |
| Windows | 원인 미확인 | `proxy_addon`, `core_network`, `cli` 의 일부 |
| Windows, Linux | Node 와 Python 의 버전에 따라 다른 동작과 문자 집합 자료. Windows 에서는 CRLF 줄바꿈도 원인 | `contrib_caido`, `contrib_pycodecs` |
| Linux | 파일 캐시 시험의 실패 | `core_source_grep` |
| Linux | 입력 파일 감시 시험의 간헐적 실패 | `core_engine` |

### 실행할 때 주의할 점

- Windows 에서만 시험하면 경로 차이로 먼저 멈추는 시험의 뒷부분을 확인할 수 없으므로 Linux 에서도 실행한다. WSL 로 복사해 실행할 때는 텍스트 파일의 줄바꿈을 LF 로 바꾼다.
- Windows 에서는 `hooks_service` 와 `p12_cli` 가 오래 걸리므로 파일을 나눠 실행한다. `PYTHONIOENCODING` 은 설정하지 않는다. 설정하면 체크리스트 검증 시험이 실패한다.
- 여러 프로세스로 동시에 실행하면 대기 시간에 기대는 시험이 간헐적으로 실패할 수 있다. 실패한 시험을 단독으로 다시 실행해 확인한다.
- 임시 폴더의 경로가 길면 Windows 의 `pull` 시험이 더 실패한다.
- 서버를 띄우는 시험을 새로 만들 때는 8765 가 아닌 포트를 쓴다.

## 바꾼 대상별로 함께 갱신할 것

| 바꾼 대상 | 함께 갱신할 것 |
|---|---|
| 체크리스트 조각 `xraygun/checklists/parts/*.yaml` | 아래의 병합, 검증, 문서 생성 명령 |
| 점검 항목이나 저장소 추가 | `xraygun/knowledge/` 의 항목 설명(`items/`)과 안내(`manual_stores.yaml`, `tools.yaml`), `xraygun/stores/classify.py` 의 저장소 목록 |
| 양호 판정이 달라지는 기준 | `xraygun/checks/base.py` 의 `RULES_VERSION` 을 1 올림. 이전 기준의 결과는 다시 점검할 때까지 양호의 근거에서 빠짐. [설계 문서](../../SPEC.md)와 [판정 기준](verdicts.md)도 수정 |
| 저장·로그 값의 판정 규칙 | Python 과 JavaScript 를 함께 수정. 공통 자료는 `tests/fixtures/sql_secrets.yaml` |
| 내장 후킹 스크립트 | `xraygun hooks lint --demo --builtin` 으로 검사하고 [후킹 문서 17절](../../HOOKS.md#17-내장-스크립트-카탈로그와-태그)의 목록 갱신 |
| 후킹 스크립트나 태그의 한국어 이름 | `xraygun/tui/names.py` 와 `xraygun/web/js/names.js` |
| 애드온의 이벤트 형식과 `mask_mode` 처리 | Burp 확장과 Caido 플러그인의 같은 코드, Burp 비교 자료(Burp 확장 폴더에서 `gradle test "-Dxraygun.updateGolden=true"`) |
| 보고서의 절 | `xraygun/report.py` 와 `xraygun/web/js/tabs/report.js` 의 `SECTIONS` |
| 화면 구성 | `docs/screenshots/` 의 그림. 만드는 방법은 `scripts/screenshots/` 의 파일마다 머리 주석에 있음 |
| iOS 시뮬레이션 앱 | `python xraygun/demo/ios/_make_fixtures.py` |
| 명령, 옵션, 화면의 이름 | `docs/guide/ko` 와 `docs/guide/en` 을 함께 수정하고 `tests/test_docs.py` 실행 |

체크리스트를 고친 뒤 실행하는 명령은 다음과 같다. `docs/CHECKLIST.md` 는 만들어지는 파일이므로 직접 고치지 않는다.

```bash
python scripts/merge_checklist.py
python scripts/validate_checklist.py xraygun/checklists/mobile_masvs_ko.yaml
python scripts/export_checklist.py
```

## 개발 규칙

- 화면과 보고서의 문구는 한국어 명사형으로 끝내고, 판정 문구는 `<관찰 사실> → <영향/판단>` 형식으로 쓴다. `tests/test_core_tone.py` 는 합니다체, 이모지, 물결표, `→` 가 아닌 화살표만 찾으므로 나머지는 직접 확인한다.
- 증적에는 값의 원문을 적고, 값을 보여 주는 화면, 명령, 보고서에는 원문 포함 경고를 함께 표시한다. 판정과 태그는 `traffic.mask_mode` 와 관계없이 같아야 한다.
- 값의 이름으로 민감한 값을 추측하는 규칙은 더 늘리지 않는다. 놓친 값은 점검자가 `민감 표시` 로 처리한다. 탐지 성능은 규칙을 모르는 사람이 만든 자료로 잰다.
- 자동으로 적용되는 내장 후킹 스크립트(`mode: observe`)는 관측만 하고 앱 동작을 바꾸지 않아야 한다. 보호 기능을 우회하는 등 앱 동작을 바꾸는 스크립트는 `mode: technique` 로 만든다. 이런 스크립트는 직접 적용할 때만 동작하고, 적용하는 동안 관련 항목의 판정이 보류된다.
- 웹 대시보드에는 인라인 스크립트와 스타일, 외부 주소를 쓰지 않는다. 앱에서 온 문자열은 HTML 로 해석하지 않고, 탭의 CSS 는 그 탭에만 적용한다.
- 대시보드의 색은 취약(빨강), 고른 것(파랑), 노출된 값(노랑)에만 쓴다.
- 시험 자료와 시뮬레이션에는 가상 값만 넣는다. 고객 앱(APK, IPA), 증적, `xraygun.yaml`, 토큰은 커밋하지 않는다. `.gitignore` 에 기본 제외 규칙이 있다.
- 이름은 다음과 같이 쓴다. 제품 이름은 `x-raygun`, 명령과 패키지는 `xraygun`, 환경 변수는 `XRAYGUN_*`, 스크립트 머리말은 `// @xraygun`, 스크립트 도우미는 `xr.*` 이다.
- 설계 문서와 주석의 `P12`, `B25`, `§4.7` 같은 표기는 저장소에 없는 메모의 번호이다. 코드를 읽을 때는 무시해도 된다.

## 실기기 확인

자동 시험은 실제 기기를 쓰지 않는다. 확인을 마친 범위는 [보안과 한계](security.md#확인한-환경)에, 기기에서 확인하는 절차는 [후킹 문서 20절](../../HOOKS.md#20-실기기-수용-점검-절차)에 있다. 아래는 아직 확인하지 못한 것이다.

- Android 사용자 저장소에 CA 를 설치한 상태의 트래픽과 `xraygun ca check` 의 결과
- 앱 화면을 조작하는 동안의 저장소 변경 확인과 `후킹`, `트래픽` 탭, 화면에서 덤프를 시작하고 중단하는 동작
- 서버를 다시 켠 뒤 저장된 트래픽으로 이어지는 판정
- `[수동]` 안내에 적은 경로와 명령
- 실제 Burp Suite 와 Caido 에 확장을 불러온 상태의 전송
- iOS 의 후킹, 프록시, 덤프 전체
- 탈옥 iPhone 의 SSH 접속과 저장소 읽기, 신뢰 저장소 확인과 기기의 인증서 신뢰 설정 비교
- Android 13 이상의 SDK 샌드박스에서 나온 트래픽의 구분
- IPv6 로만 연결된 서버와 프록시
- 앱을 새로 켜서 연결하는(spawn) 도중에 도구를 끄거나 USB 를 뽑았을 때의 앱 상태

기기나 도구에서 처음 보는 출력 형식을 발견하면 고객 정보를 지운 원문을 시뮬레이션 자료와 시험에 추가한다.

## 범위에서 뺀 기능

HTTP 재전송과 퍼징, Frida Gadget 삽입, 추적 도메인 목록 내장은 의도적으로 넣지 않았다. 이유는 [보안과 한계](security.md#제공하지-않는-기능)에 있다.

Burp 확장과 Caido 플러그인은 기기의 소스 포트(`client.port`)와 프록시 방식(`client.mode`)을 전달하지 못한다. 두 프로그램의 확장 API 에 그 값이 없기 때문이다.
