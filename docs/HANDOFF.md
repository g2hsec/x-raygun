# 인수인계 문서

다음 작업자가 저장소를 받아 바로 이어서 개발하기 위한 요약. 사용법은 [README](../README.md), 설계는 [SPEC](SPEC.md),
후킹 스크립트 작성은 [HOOKS](HOOKS.md) 참조.

## 1. 현재 상태

| 구분 | 상태 |
|---|---|
| 점검 항목 | 98개 (자동 또는 자동+수동 96개, 수동 2개), 점검 스펙 278개 |
| 자동 점검 플러그인 | 50개 |
| 내장 후킹 관측 스크립트 | 59개 (Android·iOS) |
| 화면 | 터미널 TUI, 웹 대시보드, 명령행 (같은 엔진 상태 공유) |
| 프록시 연동 | mitmproxy 애드온, Burp Suite 확장, Caido 플러그인, HAR·Burp·Caido 파일 가져오기 |
| 자동 시험 | 3,392개, 실패 0건 |
| 실기기 시험 | 미수행 → 4.2절 |

## 2. 설치와 실행

```bash
git clone https://github.com/g2hsec/x-raygun.git
cd x-raygun
python -m venv .venv
. .venv/bin/activate
pip install -e '.[apk,hooks,dev]'
xraygun serve --demo android      # 기기 없이 시뮬레이션, http://127.0.0.1:8765
```

- Python 3.10 이상. mitmproxy 는 Python 3.12 이상의 별도 환경에 설치 (README 2.1절).
- 실기기 준비와 프로젝트 설정 파일(`xraygun.yaml`)은 README 3절과 4절.
- 이름 규칙: 제품 표시명 `x-raygun`, 명령·패키지·설정 파일 `xraygun`, 환경 변수 `XRAYGUN_*`, 후킹 스크립트 머리말 `// @xraygun`,
  스크립트 도우미 객체 `xr.*`, 메시지 스키마 `xraygun.hook/1`·`xraygun.flow/1`.

## 3. 시험과 갱신 절차

```bash
pytest -q -p no:cacheprovider                                              # 전체 시험 (약 5분에서 7분)
XRAYGUN_MITM_PYTHON=<mitmproxy 환경의 python> pytest -q -p no:cacheprovider    # mitmproxy 연동 시험 포함
(cd contrib/burp-xraygun-forwarder && gradle test jar)                     # Burp 확장 (JDK 21, Gradle 8)
node contrib/caido-xraygun-forwarder/build.mjs --out /tmp/caido-pkg         # Caido 플러그인 (node 20.6 이상)
```

- 환경에 도구가 없으면 해당 시험은 실패가 아니라 생략으로 집계된다. 생략 사유는 `pytest -rs` 로 확인.
- Maven Central 이 요청을 제한(HTTP 429)하면 Burp 빌드 시험이 생략된다. 잠시 뒤 다시 실행하거나 Gradle 사용자 설정에 미러 지정.

| 바꾼 대상 | 함께 갱신할 것 |
|---|---|
| `xraygun/checklists/parts/*.yaml` | `python scripts/merge_checklist.py` → `python scripts/validate_checklist.py xraygun/checklists/mobile_masvs_ko.yaml` → `python scripts/export_checklist.py` |
| 내장 후킹 스크립트 | `xraygun hooks lint --demo --builtin`, HOOKS 17절 목록 |
| 애드온의 이벤트 형식·마스킹 | Burp 확장과 Caido 플러그인의 대응 코드, Burp 골든 데이터 (`gradle test -Dxraygun.updateGolden=true`) |
| 화면 구성 | `docs/screenshots/` (절차는 `scripts/screenshots/` 각 파일의 머리 주석) |
| iOS 시뮬레이션 앱 | `python xraygun/demo/ios/_make_fixtures.py` |

개발 규칙:

- 화면·리포트·문서 문구는 한국어 명사형 종결. 판정 문구는 `<관찰 사실> → <영향/판단>` 형식. `tests/test_core_tone.py` 가 검사.
- 내장 후킹 스크립트는 관측 전용이며 앱 동작을 바꾸지 않는다. 앱의 보호 기능을 무력화하는 스크립트는 저장소에 넣지 않는다.
  점검자가 직접 만든 스크립트는 각자의 프로젝트 `hooks/` 디렉터리에서 `mode: technique` 로 관리.
- 문서의 `P12`·`P13`·`P14` 와 코드 주석의 `D3`·`B25`·`§4.7` 같은 표기는 이전 개발 단계와 설계 메모의 번호. 해당 메모는 저장소에 없음.
- 고객 앱(APK·IPA), 증적, `xraygun.yaml`, 토큰은 커밋 금지. `.gitignore` 에 기본 제외 규칙 포함.

## 4. 남은 작업

### 4.1 알려진 결함: 후킹 세션 디렉터리가 정리되지 않는 경우

- 증상: `hooks.restore_hours`(기본 24시간) 안에 서버를 반복해서 재시작하면 `hooks.keep_sessions` 를 넘겨도 이전 세션 디렉터리가 삭제되지 않음.
  개발 중 249개, 1.3 GB 까지 증가한 사례 확인.
- 원인: `xraygun/hooks/service.py` 의 `_protected_sessions` 가 보존 대상 세션의 병합 이력(`_session_chain`) 전체를 보호하고, 이 이력은 재시작마다 이어져 계속 길어짐.
- 제안: 병합 이력 보호를 `restore_hours` 안에 시작한 세션으로 한정. 수동 지정 증적(pin)이 있는 세션은 항상 보존.
- 함께 할 일: README·HOOKS 의 보존 규칙 설명 수정, `tests/test_hooks_service.py` 에 회귀 시험 추가.
- 임시 조치: 진단이 끝난 프로젝트의 `evidence_dir/hooks/` 에서 필요 없는 세션 디렉터리를 직접 삭제.

### 4.2 실기기 검증

자동 시험은 가짜 기기와 시뮬레이션 자료로만 수행했다. 루팅 Android 와 탈옥 iOS 에서 HOOKS 20절의 수용 점검 절차를 먼저 수행하고,
아래 항목을 확인한다. 전체 목록은 README 13절 `한계와 위험`.

- 실제 Burp Suite 와 Caido 에 확장을 불러온 상태의 전송
- iOS 신뢰 저장소 확인(`xraygun ca check --ssh`, `--db`)과 실제 기기의 인증서 신뢰 설정 대조
- Android 13 이상 SDK 샌드박스 프로세스의 트래픽 귀속
- IPv6 로만 연결된 서버와 프록시

실기기에서 다른 출력 형식을 발견하면 원문에서 고객 정보를 지운 뒤 시뮬레이션 자료와 시험에 추가해 고정한다.

### 4.3 운영자가 채울 설정

- `target.package`, `target.device`: 점검 대상 앱과 기기
- `traffic.first_party_hosts`: 점검 대상 서버 도메인
- `traffic.pii_markers`: 시험 계정의 이름·전화번호 등 추적할 값
- `traffic.ingest_token` 과 `traffic.allow_remote_ingest`: 프록시와 도구가 서로 다른 PC 에 있을 때 필수
- `traffic.ca_file`: 사용하는 프록시의 CA 인증서
- 기기의 `frida-server`: PC 의 `frida` 와 같은 버전

### 4.4 범위에서 제외한 기능

HTTP 재전송·퍼징, Frida Gadget 삽입, 추적기 목록 내장. Burp 확장과 Caido 플러그인은 두 도구의 API 에
값이 없어 기기 소스 포트(`client.port`)와 프록시 모드(`client.mode`)를 전달하지 못한다.
