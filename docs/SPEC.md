# x-raygun 개발 사양 (v0.1)

모바일 앱(Android/iOS) 취약점 진단 체크리스트를 실시간으로 점검·모니터링하는 도구. 하나의 점검 엔진 상태를
CLI(TUI)와 웹 대시보드 두 프런트엔드가 공유한다. 본 문서는 병렬 개발 워크스트림이 공통으로 따르는 계약이다.
Frida 런타임 계측(후킹 서비스, `hook.*`)과 프록시 트래픽 분석(트래픽 서비스, `flow.*`)은 같은 엔진 프로세스 안의 선택 서비스이며 사양은 13절,
후킹 스크립트 작성 규약은 [docs/HOOKS.md](HOOKS.md).

## 1. 원칙

- 표준: OWASP MASVS v2.1.0(24 컨트롤), MASWE v1.0.0(78 약점), MASTG v2.0.0(테스트 절차), OWASP Mobile Top 10 2024.
  모든 체크리스트 항목은 MASVS 컨트롤 1개, MASWE ID 1개 이상, Mobile Top 10 ID 1개 이상에 매핑한다. MASTG v2 테스트가
  존재하면 ID 를 기재한다. 표준 인덱스: `xraygun/standards/*.json`, 요약: `docs/standards/MASVS-<CAT>.md`.
- 자동화: 자동 판정을 신뢰할 수 있으면 `auto`, 자동 증적 수집 후 점검자가 확정하면 `hybrid`, 자동화가 불가능하면
  `manual`(MASTG 절차 요약 `howto` 필수). 실기기(adb / libimobiledevice) 연결을 전제로 하되, 기기·바이너리가 없으면
  플러그인은 `skip` 을 반환하고 항목은 `미점검` 으로 남는다. 네트워크가 필요한 플러그인은 실패 시 `review` 로 강등한다.
- 표현: 한국어 전문 용어, 명사형 종결. 이모지·감탄문·구어체·금지어(scripts/validate_checklist.py 의 BANNED 목록) 사용 금지. 판정 문구는 `<관찰 사실> → <영향/판단>` 형식.
  검증기(`prose_problems`)는 항목 `title`·`description`·`howto` 와 모든 스펙 요약 문구·패턴 `desc` 에서 느낌표·물결표(전각 문자 포함)·`→` 외의 화살표 기호·서술형 종결
  (합니다체·해요체)·금지 단어를 오류로 처리한다. 범위는 `5–3600` 처럼 `–` 로 쓴다.
  영문 식별자(`android:exported`, `NSAllowsArbitraryLoads`)는 원문 유지. 코드 식별자·주석 키워드는 영어.
- 오프라인: 대시보드는 외부 CDN·폰트를 쓰지 않는다(진단 네트워크 격리 환경).
- 관측 전용 계측: 내장 후킹 스크립트(`xraygun/hooks/builtin/*.js`)는 MASTG 동적 테스트가 요구하는 API 호출과 인자(마스킹)만 기록하고 반환값·앱 동작을
  바꾸지 않는다. 앱의 보호 기능을 무력화하는 우회(technique) 스크립트는 내장하지 않으며 점검자가 저장한 `mode: technique` 스크립트만 수동 적용 대상이고,
  적용 중에는 관련 항목 판정을 보류한다(13.9, 13.13). 점검 권한이 확인된 자기 소유 앱과 루팅·탈옥 테스트 기기에만 사용한다.
- 증적 위생: 후킹 페이로드와 프록시 트래픽은 저장 전에 두 단계(스크립트·애드온의 1차, 서버의 2차)로 마스킹하며 마스킹을 끄는 설정은 없다. 점검자 입력
  테스트 값(`traffic.pii_markers`)은 `<marker:k>` 로만 남는다.

## 2. 아키텍처

```
xraygun serve  : Engine + REST/WebSocket API + 웹 대시보드 (uvicorn)
xraygun tui    : Textual TUI, 서버에 WebSocket 클라이언트로 접속
xraygun start  : 단일 프로세스 (Engine + 대시보드 서버 task + TUI, InProcessClient)
xraygun status/set/run/report/watch : HTTP/WS 클라이언트 명령
xraygun hooks/flows/proxy/ca : 후킹 스크립트·Frida 세션, 프록시 트래픽, 기기 프록시·CA 도우미 (오프라인 -p/--demo 또는 --server)
mitmdump -s xraygun/proxy_addon.py : 프록시 플로우를 POST /api/flows 로 전달하는 독립 애드온 (xraygun 을 import 하지 않음)
Caido 백엔드 플러그인 contrib/caido-xraygun-forwarder : 같은 xraygun.flow/1 이벤트를 POST /api/flows 로 전달 (node 빌드, xraygun 을 import 하지 않음)
Burp Suite 확장 contrib/burp-xraygun-forwarder : 같은 xraygun.flow/1 이벤트를 POST /api/flows 로 전달 (Java 21·Gradle, xraygun 을 import 하지 않음)
```

| 모듈 | 역할 | 상태 |
|---|---|---|
| `xraygun/models.py` | Status, CheckItem, ItemState(`pinned` 수동 지정 증적 포함), CheckResult, Target | 완료 |
| `xraygun/checklist.py` | YAML 로더(필드 검증, 표준 매핑 파싱, `covers` → `tags`, check 의 `interval`·`timeout`) | 완료 |
| `xraygun/config.py` | `xraygun.yaml` 로더(`engine`·`hooks`(`HooksConfig`)·`traffic`(`TrafficConfig`) 매핑, 경로 해석, 시작 경고 `ProjectConfig.warnings`), `demo_project(platform)`(후킹·트래픽 시뮬레이션 포함) | 완료 |
| `xraygun/engine.py` | 상태 저장, 이벤트 버스, 스케줄러(플랫폼 필터·실행 대기열·초기화 재실행), 플러그인 실행(시간 상한·협조 중단), 집계, 기기 연결 감시, 입력 변경 감시, 점검 환경·아티팩트 기록, plugin_state 영속화, 후킹·트래픽 서비스 연결(`EngineBridge`, `trigger_checks`, `_deferred_now`, 스크립트 자동 연결, `pin_evidence`; 13.1) | 완료 |
| `xraygun/server.py` | FastAPI REST + `/ws`, 정적 대시보드 서빙, `/evidence/*` 증적 파일 제공(MIME 정책), `/api/device`, `/api/hooks*`, `/api/flows*`(수집 가드), `/api/items/{id}/pins` (13.14) | 완료 |
| `xraygun/client.py` | `WsClient`(HTTP/WS), `InProcessClient`(엔진 직접), `evidence(path)`, 후킹·트래픽·수동 증적 메서드 9개 (13.14) | 완료 |
| `xraygun/report.py` | Markdown·JSON 리포트 (표준 매핑 컬럼, 기기 상태·점검 환경·아티팩트 절, 후킹 관찰·트래픽 요약 절, 수동 지정 증적, 판정 확정·비고 이력; 형식 버전 3, 13.16) | 완료 |
| `xraygun/standards.py` | MASWE/MASTG/MASVS/Top10 조회 | 완료 |
| `xraygun/checks/*` | 플러그인 (5절; `hook.py` 의 `hook.*`, `flow.py` 의 `flow.*` 포함) | 완료 |
| `xraygun/hooks/` (`__init__`, `service`, `driver`, `scripts`, `bridges`, `protocol`, `demo`, `doctor`) | 후킹 서비스: 상태 기계, 기기·프로세스 선택, 스크립트 탐색·머리말·lint·템플릿, 브리지 조립, 메시지 규약·마스킹·버퍼·증적·복원, 라우팅, `DemoFrida`, `probe_frida` (13.2–13.9) | 완료 |
| `xraygun/hooks/builtin/*.js`, `templates/*.js`, `bridges/` | 내장 관측 스크립트 59개와 `_prelude.js`(`xr.*`), `hooks new` 템플릿 4개, frida-tools 14.13.1 브리지 번들(`COPYING`, `MANIFEST.json`) | 완료 |
| `xraygun/flows/` (`__init__`, `model`, `masking`, `parsers`, `store`, `hosts`, `attribution`, `service`, `demo`) | 트래픽 서비스: 플로우 모델, 도출 후 마스킹, 가져오기 파서, 저장소·캡처 세션, 호스트 분류, 귀속, 수집·감시·트리거, `DemoTraffic` (13.10–13.13) | 완료 |
| `xraygun/proxy_addon.py` | mitmproxy 애드온 `XraygunForwarder` (표준 라이브러리와 mitmproxy 만 사용, 13.15) | 완료 |
| `contrib/caido-xraygun-forwarder/` | Caido 백엔드 플러그인: `src/core.js`(순수 JavaScript, import 는 생성 자료 `src/pycodecs.js` 하나: 애드온 마스킹·본문 서술자·이벤트·전송 규칙 이식, Python 코덱 charset 해석·inflate·SHA-256·UTF-8 직접 구현), `src/index.js`(`init(sdk)`, `caido:http` 전송), `build.mjs`(단일 ESM 묶음·`plugin_package.zip`) (13.15) | 완료 (Caido 런타임 실기기 미검증) |
| `contrib/burp-xraygun-forwarder/` | Burp Suite Montoya 전송 확장 (Java 21·Gradle, 패키지 `com.xraygun.burp`: `XraygunForwarderExtension`·`ProxyCapture`·`SettingsPanel`·`SettingsStore`, Montoya 비의존 `com.xraygun.burp.core`: `EnvelopeBuilder`·`Masking`·`BodyCapture`·`Bodies`·`PyCodecs`·`Forwarder`·`HttpTransport`·`Selftest`; 애드온과 같은 `xraygun.flow/1` 봉투·마스킹·배치 규칙, 13.15) | 완료 (실제 Burp·실기기 미검증) |
| `contrib/tools/gen_pycodecs.py` | 두 전송 확장 공용 charset 자료 생성기: Python 3.13 codecs 의 별칭 335개·1바이트 표 71개·KS X 1001 표·EUC-KR 조합 순서열 → Caido `src/pycodecs.js`·Burp `pycodecs.json` (생성 전 참조 해석기와 실제 코덱의 일치를 모든 1·2바이트 열로 자기 검증, `--check` 최신 여부) (13.15) | 완료 |
| `xraygun/deviceproxy.py` | Android 기기 프록시·CA 도우미(adb), 시스템 CA tmpfs 주입 게이트, 소켓 소유자 표·UID 패키지 표(13.12 귀속), iOS 수동 절차 안내 (13.15) | 완료 |
| `xraygun/deviceproxy_ios.py` | iOS 신뢰 저장소(TrustStore.sqlite3) SSH 점검: 사본 해석·TLS 신뢰 평가·SSH 전송 (13.15) | 완료 (실기기 미검증) |
| `xraygun/checklists/parts/*.yaml` → `mobile_masvs_ko.yaml` | 체크리스트 (98개 항목, `scripts/validate_checklist.py` 로 검증; `docs/CHECKLIST.md` 는 `scripts/export_checklist.py` 생성물) | 완료 |
| `xraygun/tui.py` | TUI | 완료 |
| `xraygun/cli.py` | CLI | 완료 |
| `xraygun/web/{index.html,app.js,style.css}` | 대시보드 | 완료 |
| `xraygun/demo/{android,ios}/`, `demo/hooks/`, `demo/traffic/` | 시뮬레이션 픽스처 (후킹 재생 jsonl, `custom_demo.js`, HAR·이벤트 jsonl) | 완료 |
| `tests/` | pytest (네트워크·기기 불필요) | 완료 |

실행 환경: 저장소 최상위 디렉터리, 가상환경 `.venv` (`. .venv/bin/activate`). 테스트: `pytest -q`. Windows 네이티브 실행 조건은 12절.

## 3. 데이터 모델 (`xraygun/models.py`)

- `Status`: `pending`(미점검) `running`(점검중) `pass`(양호) `fail`(취약) `review`(확인필요) `na`(해당없음) `error`(오류).
  표시 문자열은 `STATUS_KO`, 심각도 `SEVERITY_KO`(high=상, medium=중, low=하, info=정보), 방식 `METHOD_KO`.
- `CheckItem`: id, group, title, description, severity, platform[], method, checks[CheckSpec(name, params, interval, timeout)],
  refs[], howto, masvs, maswe[], mastg[], mtop10[], tags[] (`covers:<CODE>` 포함).
- `CheckSpec.timeout`: 플러그인 1회 실행 시간 상한(초). YAML check 정의의 `timeout` 키, 기본 `DEFAULT_CHECK_TIMEOUT`=120,
  하한 `MIN_CHECK_TIMEOUT`=5. `parse_check_timeout` 이 `__post_init__` 에서 정규화하며 bool·비정수·5 미만은 ValueError
  (로더는 `ChecklistError("<ID>: <플러그인>: timeout 은 5 이상의 정수(초): ...")` 로 변환). 상한 3600 은 저작 시 검증기만 검사한다.
  엔진은 초과 시 `error` 결과로 대체하고 실행 슬롯을 해제한다(6절). `interval` 은 주기(초, 없으면 1회성)이며 하한 5 는 검증기 규칙.
- `ItemState`: status, note, evidence[], results{check: CheckResult dict}, updated_at, updated_by, evaluated_at(마지막 자동 실행 시각, 미수행 포함), locked,
  history[], auto_summary, note_manual, pinned[].
  - `pinned`: 점검자가 지정한 수동 증적 `{kind: flow|hook, ref, label, note, ts, by: "manual"}` 목록(항목당 50건). 자동 집계·`pending` 초기화가 지우지 않으며
    `to_dict` 가 내보내고 `from_dict` 는 키가 없어도 받는다(13.1).
  - `history` 원소는 `{ts, status, by, note(200자), kind}` 이고 최근 50건(`HISTORY_LIMIT`)을 보관한다. `kind`: `auto`(자동 점검으로
    상태가 바뀜) / `manual`(수동 판정으로 상태가 바뀜) / `confirm`(같은 상태로 수동 확정, 잠금) / `note`(비고만 변경). 이전 형식
    (kind 없음)은 그대로 보존한다. 리포트는 `confirm`·`note` 를 항목 이력 절에 싣는다.
  - `auto_summary`: 최근 자동 점검 집계 요약(자동 점검만 갱신). `note` 는 표시용 비고로, 점검자 비고가 없으면(`note_manual=False`)
    자동 집계 요약을 그대로 반영하고, 점검자가 비고를 입력하면(`note_manual=True`) 자동 점검이 `note` 를 덮어쓰지 않고
    `auto_summary` 에만 기록한다. 빈 비고 입력은 비고 삭제이며 `note` 는 `auto_summary` 표시로 복귀한다. 이전 형식 상태 파일
    (note 단일 필드)은 `updated_by` 가 `auto(` 로 시작하지 않는 비고를 점검자 입력으로 간주한다.
  - 수동 판정은 `locked=True` 로 고정되어 자동 점검·스케줄러가 덮어쓰지 않는다(주기 예약도 제거, `next_run` 은 null). 잠금 해제
    재점검(`run_item(unlock=True)`) 또는 `pending` 초기화(결과·증적·auto_summary·플러그인 누적 상태 함께 초기화)로 해제된다.
    자동 점검 실행 도중 수동 판정이 들어오면 수동 판정·비고·증적을 유지하고 자동 결과는 results/auto_summary 에만 반영한다. 잠금 해제 재점검에서
    실행한 스펙이 전부 skip 이면 자동 결과가 없으므로 수동 판정·잠금을 유지한다(results/auto_summary 에만 미수행 사유, 갱신 시각·주체·이력 불변,
    로그 `<ID> <제목>: 자동 점검 조건 미충족 → 수동 판정 유지 (…)`). `running` 은 수동 지정 불가.
  - `pending` 초기화 의미론: 잠금 해제, results·evidence·auto_summary·플러그인 누적 상태(`plugin_state`)·주기 예약·기기 보류 목록을
    비우고, 항목에 자동 점검이 있고 (run_on_start 이거나 이미 실행된 적이 있으면) 다음 스케줄러 틱에 1회성 스펙을 포함한 전체 스펙을
    `by=reset` 으로 다시 실행한다(정적 결과 공백 방지). 자동 시작이 꺼져 있고 한 번도 실행되지 않은 항목은 주기 스펙만 정상 주기로 재예약한다.
- `CheckResult.status`: `pass|fail|review|error|skip`. 항목 집계 규칙: fail > review > error > pass, skip 은 제외,
  전부 skip 이면 `pending` + "자동 점검 조건 미충족"(잠금 해제 재점검이면 수동 판정 유지). `updated_at`/`updated_by` 는 판정 근거(상태, 실행한 스펙의 상태·요약,
  잠금 해제)가 바뀔 때만 갱신하고 마지막 실행 시각은 `evaluated_at` 에 따로 기록한다(실행한 스펙이 전부 skip 이고 상태가 그대로면 로그도 없음).
- `CheckResult.data["files"]`: 플러그인이 `evidence_dir` 아래에 남긴 파일의 상대 경로 목록(POSIX 구분자; `adb.screenshot`·
  `ios.screenshot` 의 보관 PNG, `hook.*` 의 `hooks/<세션>/<스크립트>.jsonl`·파일 증적, `flow.*` 의 `flows/flows.jsonl`). 엔진이 항목 페이로드 `files[{check, path, url}]`(url = `/evidence/<quote(path)>`) 로 노출하고
  서버가 `GET /evidence/<path>` 로 제공한다(6절). 다른 data 값은 JSON 직렬화 가능해야 상태 파일에 보존된다(불가 값은 문자열화).
- `Target`: platform(android|ios), package(패키지명/번들 ID), device(adb 시리얼/UDID, "demo"=시뮬레이션), api_hosts[],
  apk, manifest, source_dir, ipa, app_dir, evidence_dir, extra{}.
  `extra` 의 예약 키: `user`(Android 사용자 id: 0 주 사용자, 10 업무 프로필, 150 Samsung Secure Folder 등. 미설정이면 adb 플러그인이
  `pm list packages --user <u> <pkg>` 로 설치 사용자를 탐지해 플러그인 상태에 캐시하고 증적 첫 줄에 출처를 표기; 정수가 아니거나 음수면
  ValueError → 플러그인 `error`, `xraygun pull` 은 CliError), `manifests`(feature split 의 디코딩된 AndroidManifest.xml 경로 목록,
  문자열 하나 허용; 프로젝트 기준 상대 경로는 manifest/source_dir/apk 의 상위 디렉터리에서 해석하며 `manifest.*` 플러그인이 base 와
  병합), `process`(iOS 로그 필터 프로세스명; 후킹 서비스는 양 플랫폼에서 부착 대상 선택에 씀: 프로세스명(fnmatch, 중복 일치는 오류) 또는 pid 정수),
  `entitlements`(iOS entitlements 직접 지정).
  `Target.from_dict` 검증 규칙: platform 은 공백 제거·소문자화 후 android|ios 만 허용(그 외 ValueError). package 는 비어 있지
  않으면 플랫폼별 식별자 형식만 허용 — Android: 영문으로 시작하는 Java 식별자 구간 2개 이상을 점으로 연결
  (`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`), iOS: 영문/숫자로 시작하고 영문/숫자/마침표/하이픈으로 된 번들 ID
  (`^[A-Za-z0-9][A-Za-z0-9.-]*$`) 또는 Android 형식. 값이 adb shell/run-as 인자와 파일 경로에 그대로 쓰이므로 공백·따옴표·
  셸 메타문자는 ValueError(`target.package 형식 오류: ... → <플랫폼별 규칙>`). device·경로 값은 문자열화(숫자만으로 된 시리얼 대응),
  api_hosts 는 단일 문자열도 목록으로 수용.

### 3.1 프로젝트 설정 (`xraygun.yaml`, `xraygun/config.py`)

최상위 키: `name`, `checklist`(내장 이름 또는 YAML 경로), `state_file`(기본 `.xraygun/state.json`), `run_on_start`, `server{host, port}`,
`engine{...}`, `hooks{...}`, `traffic{...}`, `target{...}`(3절 Target). `server.host`(`--host`)는 `ProjectConfig.__post_init__` 이 바인드 표기로
정규화한다 (`config.bind_host`: 앞뒤 공백·IPv6 대괄호 한 쌍 제거, 빈 값·`null` 은 `127.0.0.1`). 접속 주소 `ProjectConfig.server_url` 은
`config.connect_host` 로 만든다 (IPv6 대괄호 `http://[::1]:8765`, 모든 인터페이스 바인드 `0.0.0.0` → `127.0.0.1`, `::` → `[::1]`) — 대시보드 안내·표식
`.server.json`·중복 서버 확인·`proxy addon-path` 의 `xraygun_url`·`ca install`/`ca check` 의 세션 갱신이 같은 값을 쓰고, 바인드 주소 표기
`ProjectConfig.listen_address`(`[::1]:8765`)는 수신 주소 안내·노출 경고·바인드 오류 문구에 쓴다. `engine` 매핑(`EngineConfig.from_dict`, 누락 키는 기본값, 알 수 없는 키·형식 오류는 ValueError):

| 키 | 기본 | 범위 | 의미 |
|---|---|---|---|
| `engine.max_parallel` | 4 | 1–64 | 동시에 실행하는 플러그인 스레드 수(세마포어). 초과 항목은 실행 슬롯 대기(`queued`) |
| `engine.device_poll` | 5 | 0–86400 | 기기 연결 상태 확인 주기(초). 0 이면 감시 비활성(항상 연결로 간주) |
| `engine.watch_inputs` | true | bool | target 의 manifest/apk/ipa/source_dir/app_dir 변경 감시 후 정적 점검 자동 재실행 |


`hooks` 매핑(`HooksConfig.from_dict`; 누락 키는 기본값, 알 수 없는 키는 `hooks 에 알 수 없는 키: {keys} (허용: …)`, 정수 범위 밖은
`hooks.<키> 은 {lo} 이상 {hi} 이하의 정수 (현재 값: …)`, 불리언·열거 오류는 `… 는 true 또는 false`·`… 는 a, b 또는 c` ValueError):

| 키 | 기본 | 범위 | 의미 |
|---|---|---|---|
| `hooks.enabled` | false | bool | 후킹 서비스 생성. false 면 `hook.*` skip, `/api/hooks*` 404 |
| `hooks.scripts_dir` | `hooks` | 경로 | 저장 후킹 스크립트 디렉터리(`*.js`, 한 단계 하위 포함). 없으면 시작 경고 `후킹 스크립트 디렉터리 없음: {path} → xraygun hooks init 으로 생성` |
| `hooks.mode` | `attach` | attach\|spawn | 실행 중 프로세스 부착 또는 앱 기동 후 초기화 구간부터 관측 |
| `hooks.autostart` | true | bool | 엔진 시작·기기 재연결 시 자동 부착 |
| `hooks.autobind` | true | bool | 프로젝트 스크립트 머리말 `items` 를 `hook.observe` 스펙에 자동 연결 (13.1) |
| `hooks.builtin` | `auto` | auto\|all\|none\|이름 목록 | 내장 스크립트 선택. 목록의 알 수 없는 이름은 `hooks.builtin 에 알 수 없는 내장 스크립트: {names} → xraygun hooks list --builtin` |
| `hooks.disabled` | [] | 이름 목록 | 내장·프로젝트 공통 적용 제외 |
| `hooks.bridges` | `lazy` | lazy\|prepend\|none | 브리지 조립 방식 (13.5) |
| `hooks.bridges_dir` | null | 경로 | `java.js`/`objc.js`/`swift.js` 대체 디렉터리 (없으면 `hooks.bridges_dir 에 java.js/objc.js/swift.js 없음: {path}`) |
| `hooks.runtime` | `default` | default\|qjs\|v8 | `create_script(runtime=…)` |
| `hooks.remote` | null | `host:port`(IPv6 `[::1]:27042`) | 원격 frida-server (`hooks.remote 는 host:port 형식`) |
| `hooks.remote_token` | null | 문자열 | `add_remote_device(token=)` |
| `hooks.device_timeout` | 10 | 1–120 | 기기 탐색 대기(초) |
| `hooks.attach_timeout` | 20 | 5–300 | 프로세스 탐색 + attach/spawn 예산(초) |
| `hooks.script_timeout` | 30 | 5–300 | 스크립트 1개 create+load+init 예산(초) |
| `hooks.resume_grace` | 10 | 0–60 | spawn 모드 재개 유예(초) |
| `hooks.reconnect` | true | bool | attach 모드 재부착 |
| `hooks.reconnect_delay` | 5 | 1–300 | 첫 백오프(초, 2배 증가, 상한 60) |
| `hooks.reconnect_max` | 10 | 0–100 | 연속 재부착 실패 상한(0 = 재부착 안 함) |
| `hooks.max_events` | 5000 | 100–100000 | 스크립트별 링 버퍼 |
| `hooks.max_file_bytes` | 5242880 | 1024–104857600 | `file` 메시지 크기 상한 |
| `hooks.version_policy` | `warn` | strict\|warn\|ignore | 호스트 frida 와 기기 frida-server 버전 비교 |
| `hooks.params` | {} | `{스크립트 이름: {키: 값}}` | 스크립트 파라미터 덮어쓰기 (머리말 `params` < `hooks.params` < 스펙 `args`; 내장 체크리스트 스펙은 `args` 미지정이라 이 값이 그대로 적용) |
| `hooks.spawn_aux` | {} | 키 ⊆ activity, receiver, action, uid | Android spawn 보조 옵션 |
| `hooks.wait_for_app` | true | bool | attach 모드에서 앱 미실행 시 `앱 대기`(3초 주기 무제한 재확인); false 면 `attach_timeout` 뒤 백오프 |
| `hooks.load_budget` | 120 | 30–900 | 초기 순차 적용 총 예산(초), 초과분은 `부착됨` 상태에서 백그라운드 적용 |
| `hooks.restore_hours` | 24 | 0–720 | 서비스 시작 시 같은 패키지·기기의 최근 세션 복원 창(시간, 0 이면 복원 안 함) |
| `hooks.keep_sessions` | 20 | 1–1000 | 서비스 시작 시 보존할 후킹 세션 디렉터리 수 (항목이 참조하는 증적·복원에 쓰는 세션은 개수 외 보존) |

`traffic` 매핑(`TrafficConfig.from_dict`, 같은 오류 형식; 키 간 제약 `traffic.allow_remote_ingest 는 ingest_token 설정 시에만 true 가능`):

| 키 | 기본 | 범위 | 의미 |
|---|---|---|---|
| `traffic.enabled` | false | bool | 트래픽 서비스·`/api/flows*`(없으면 404)·`flow.*`(없으면 skip)·대시보드 트래픽 패널 |
| `traffic.proxy_tool` | `mitmproxy` | mitmproxy\|burp\|caido | CA 경로·내려받기 주소·안내 문구 |
| `traffic.proxy_listen` | `127.0.0.1:8080` | `host:port` | 기기가 접속할 프록시 리스너 |
| `traffic.transport` | `usb` | usb\|wifi\|wireguard\|manual | `xraygun proxy set` 기본값과 안내. `wifi`·`wireguard` 에 루프백 리스너면 시작 경고 `transport: {t} 에서 proxy_listen 이 루프백 → 기기 도달 불가, proxy_listen 을 호스트 LAN 주소로 지정` |
| `traffic.ca_file` | null | 경로(PEM/DER X.509) | 프록시 CA. 파일이 없거나 인증서가 아니면 `traffic.ca_file 없음: …`·`traffic.ca_file 인증서 해석 실패: {path}` |
| `traffic.ingest_token` | null | 16자 이상 | `POST /api/flows` Bearer 토큰 (`traffic.ingest_token 은 16자 이상 문자열 (현재 길이: N)`). 환경 변수 `XRAYGUN_INGEST_TOKEN` 이 파일 값보다 우선 |
| `traffic.allow_remote_ingest` | false | bool | 루프백 외 피어 수락 (토큰 필수) |
| `traffic.max_flows` | 5000 | 100–200000 | 메모리 링 |
| `traffic.body_limit` | 262144 | 0–4194304 | 메시지별 디스크 보존 마스킹 본문 바이트 |
| `traffic.body_preview` | 4096 | 0–65536 | 메모리·목록 응답 미리보기 바이트 |
| `traffic.persist` | true | bool | `evidence_dir/flows/flows.jsonl` 기록 |
| `traffic.watch_dir` | null | 경로 | 내보내기 감시 디렉터리 (없으면 시작 경고 `트래픽 감시 디렉터리 없음: …`) |
| `traffic.import_dirs` | [] | 경로 목록 | `POST /api/flows/import` 추가 허용 디렉터리 |
| `traffic.first_party_hosts` | [] | 호스트 글롭 목록 | 1차 도메인 (비우면 `target.api_hosts`, 그다음 정적 분석 호스트) |
| `traffic.ignore_hosts` | [] | 호스트 글롭 목록 | 저장·판정 제외 (`os_noise` 분류) |
| `traffic.min_attribution` | 0.6 | 0.0–1.0 (`_float_option`) | 귀속 점수 판정 임계 |
| `traffic.mask_mode` | `full` | full\|partial | `partial` 은 JWT 헤더·클레임 유지(서명·민감 클레임 마스킹). 끄는 값 없음 |
| `traffic.pii_markers` | [] | 각 4자 이상 | 점검자 입력 테스트 값 (`traffic.pii_markers 원소는 4자 이상`) |
| `traffic.tracker_list` | null | 기존 파일 | `flow.hosts` 추적 도메인 목록 (없으면 `traffic.tracker_list 파일 없음: …`) |
| `traffic.foreground_sampler` | false | bool | 캡처 세션 중 1초 전면 앱 샘플링 (선택) |
| `traffic.uid_lookup` | true | bool (`_bool_option`) | Android 소켓 소유자 UID 귀속 (13.12) |
| `traffic.wireguard_apps` | [] | 패키지 이름 목록, 64개 이하, 중복 제거 | WireGuard 앱 Included Applications 선언 (`traffic.wireguard_apps 는 패키지 이름 목록 (현재 값: …)`, `traffic.wireguard_apps 원소는 패키지 이름 형식 (예: com.example.app, 현재 값: …)`, `traffic.wireguard_apps 는 64개 이하 (현재 N개)`). 시작 경고: `traffic.wireguard_apps 는 transport: wireguard 에서만 적용 → 현재 {transport}, 앱별 터널 귀속 미적용`, `iOS WireGuard 앱은 앱별 터널(Included Applications) 미지원 → traffic.wireguard_apps 는 Android 대상에만 적용`, `traffic.wireguard_apps 에 대상 앱 {package} 없음 → 터널 플로우 귀속 상향 없음 (근거만 기록)` |
| `traffic.wireguard_peer` | `10.0.0.1` | 유니캐스트 IP 주소 (`traffic.wireguard_peer 는 IP 주소 (예: 10.0.0.1, 현재 값: …)`, `traffic.wireguard_peer 는 기기 WireGuard 터널 주소(유니캐스트 IP, 예: 10.0.0.1) → 루프백·미지정·멀티캐스트·브로드캐스트 주소 불가 (현재 값: …)`; IPv4 사상 주소는 IPv4 기준으로도 검사) | WireGuard 터널 안 기기 주소 (`Attributor.set_wireguard` 도 루프백·미지정·멀티캐스트 피어를 무시) |
| `traffic.auto_session` | true | bool | 서비스 시작 시 활성 세션이 없으면 `자동 시작` 세션(`ca_trust: unknown`) |
| `traffic.import_max_mb` | 64 | 8–2048 | `json.load` 기반 가져오기(HAR, Caido JSON) 크기 상한 |
| `traffic.bodies_max_mb` | 1024 | 64–65536 | `flows/bodies/` 상한 |
| `traffic.scan_binary` | true | bool | 바이너리 본문의 출력 가능 구간을 마커·민감 패턴으로 검사 |

`load_project` 는 `hooks.scripts_dir`, `hooks.bridges_dir`, `traffic.ca_file`, `traffic.watch_dir`, `traffic.import_dirs`, `traffic.tracker_list` 를 프로젝트 파일
기준 절대 경로로 바꾸고 오류가 아닌 상태(스크립트·감시 디렉터리 없음, 루프백 리스너)는 `ProjectConfig.warnings` 에 모은다. `HooksConfig.to_dict()`·
`TrafficConfig.to_dict()`(`ProjectConfig.to_dict()` 를 거쳐 `doctor --json` 이 출력)는 `remote_token`·`ingest_token` 과 `hooks.params` 의 민감 이름 키
(`checks.adb.sensitive_name`: `password`·`api_key`·`auth_token` 등, 스크립트 이름은 제외)의 값을 `설정됨 (N자)`, `traffic.pii_markers` 와 `hooks.params` 의 `pii_markers`
를 `<marker:k>` 자리표시자(목록·매핑·단일 값의 모양 유지)로 가린다(표시 전용: `cfg.hooks.params` 와 스크립트에 전달되는 값은 그대로). `target` 보조 키와
`hooks.params` 의 값은 해석 시 JSON 값으로 정규화한다(`models.json_compatible`: 날짜·시각 → ISO 8601 문자열, `!!set`·튜플 → 목록, 그 밖의 형식은
`<경로> 는 JSON 값(문자열·숫자·true/false·null·목록·매핑)이어야 함 (현재 형식: …)` 오류). `demo_project()` 는 후킹(`enabled, autostart, mode: attach, builtin: auto, scripts_dir` = 임시 작업 디렉터리의 `hooks/`)과 트래픽(`enabled,
first_party_hosts: ["*.demo.test"], pii_markers: ["alice@demo.test"]`)을 켜며 `target.device == "demo"` 가 시뮬레이션 서비스를 고른다. `xraygun init`
템플릿에는 `hooks:`·`traffic:` 블록(주요 키와 주석)이 들어가고 `hooks/README.md`·`hooks/example_observe.js.disabled` 가 함께 생긴다.

CLI `_build_engine` 은 `Engine.__init__` 시그니처가 받는 키만 넘긴다. 데모 프로젝트(`--demo`)는 `state_file=None`(저장 없음),
`evidence_dir` 은 임시 디렉터리 아래.

## 4. 체크리스트 YAML

조각 파일 `xraygun/checklists/parts/NN_<category>.yaml` (NN: 01 STORAGE, 02 CRYPTO, 03 AUTH, 04 NETWORK, 05 PLATFORM,
06 CODE, 07 RESILIENCE, 08 PRIVACY). `python scripts/merge_checklist.py` 로 `mobile_masvs_ko.yaml` 생성,
`python scripts/validate_checklist.py --part <조각>` / `python scripts/validate_checklist.py <전체>` 로 검증(종료 코드 0 필수),
`python scripts/export_checklist.py` 로 `docs/CHECKLIST.md` 재생성(`--check` 는 최신 여부만 확인, 다르면 종료 코드 1).

```yaml
group:
  id: STORAGE
  title: 저장소 (MASVS-STORAGE)
  description: 단말 내 민감 데이터의 안전한 저장과 유출 방지
  masvs: [MASVS-STORAGE-1, MASVS-STORAGE-2]
items:
  - id: STORAGE-01                      # <CATEGORY>-NN, 카테고리 내 일련번호 (MASVS 컨트롤 → MASWE ID 순 정렬)
    group: STORAGE
    title: 내부 저장소 민감 데이터 비암호화 저장
    masvs: MASVS-STORAGE-1
    maswe: [MASWE-0006]                  # 1개 이상. 모든 MASWE ID 가 최소 1개 항목에 매핑되어야 함
    mastg: [MASTG-TEST-0201, MASTG-TEST-0308]   # v2 테스트 ID (docs/standards 참조). deprecated v1 ID 는 기재하지 않음
    mtop10: [M9]                         # 1개 이상
    covers: [COMMON-02]                  # 플랫폼 상세 점검 코드 (아래 표). 해당 시에만
    platform: [android, ios]
    severity: high                       # high|medium|low|info
    method: hybrid                       # auto|hybrid|manual
    tags: [android-storage, ios-storage] # 자유 태그 (선택)
    description: >
      2–4문장. 약점 정의(MASWE requirement/threat 기반), 영향, 점검 범위.
    howto: |
      [공통] 수동 확인 절차 요약. MASTG-TEST ID, 사용 도구(Frida, objection, Burp 등) 명시.
      [Android] run-as/su 로 /data/data/<pkg> 의 shared_prefs, databases, files 확인 ...
      [iOS] 탈옥 기기에서 /var/mobile/Containers/Data/Application/<UUID>/ 확인, objection ios plist cat ...
    checks:
      - name: source.grep
        params:
          mode: match_is_fail
          fail_summary: 민감 데이터 평문 저장 API 사용 흔적 → 기기 접근 시 자격증명·개인정보 직접 노출
          pass_summary: 민감 키 저장·world-readable 패턴 없음 → 저장 API 사용 범위는 수동 확인
          patterns:
            - {regex: 'MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE', desc: world-readable 모드}
            - {regex: 'putString\(\s*"[^"]*(pass|pwd|pin|token|secret|card)[^"]*"', desc: SharedPreferences 민감 키, flags: i}
      - name: adb.prefs_plaintext
        interval: 60                     # 초. 주기 스펙(없으면 1회성). 실행 완료 시점 + interval 에 재예약(최소 간격)
      - name: adb.sqlite_scan
        interval: 120
        timeout: 300                     # 초. 플러그인 1회 실행 상한(5–3600, 기본 120). 여러 파일을 순차로 읽는 스펙은 명시
        params:
          include_wal: true              # 기본값과 같지만 명시: <db>-wal 프레임도 스캔
    refs: [https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0006/]
```

작성 규칙

- 정규식은 YAML 작은따옴표 문자열로 쓴다(백슬래시 그대로). 각 `patterns` 원소는 `{regex, desc, flags?}`.
- 요약 문구(CLA-11, 검증기 오류): `source.grep`·`ios.binary_strings` 의 `match_is_fail`/`match_is_review` 모드는 `fail_summary`
  (그대로 출력)와 `pass_summary` 를 모두 적고 `<관찰 사실> → <영향/판단>` 형식으로 `→` 를 포함한다. `match_is_pass` 모드의
  `pass_summary` 는 관찰 사실만 쓰고 `→` 를 넣지 않는다(플러그인이 건수와 판단 절을 덧붙임). `absent_summary` 는 모드와 무관하게
  `→` 를 포함하며 `match_is_pass` 모드에서는 필수. 플러그인이 런타임에 기본 판단 절을 덧붙이더라도 YAML 자체가 규칙을 만족해야 한다.
- `refs` 는 `http://` 또는 `https://` 로 시작하는 URL 만 허용(UI-15, 검증기 오류).
- 표준 매핑 일관성(CLB-01/REQ-05, 검증기 오류): 항목이 인용한 MASTG 테스트의 공식 소속 MASWE(`xraygun/standards/mastg_tests.json`)가
  항목 `maswe` 와 교집합을 가져야 한다. 소속 MASWE 가 없는 테스트는 제외. 교차 참조가 필요하면 소속 MASWE 를 `maswe` 에 추가하고
  (항목 고유 MASWE 를 첫 번째로 둔다) description·refs 에 근거를 적는다.
- 플러그인 params 키는 5절 로스터의 params 열에 있는 키만 허용(검증기 `PLUGIN_PARAM_KEYS`). 값 형식 규칙: `manifest.permissions` 의
  `extra_dangerous` 는 비어 있지 않은 문자열 목록, `adb.sqlite_scan` 의 `include_wal` 과 `adb.flag_secure` 의 `strict_windows` 는
  YAML 불리언(`true|false`; `"yes"`·`1`·`null` 은 오류), `adb.webview_debug` 는 params 를 받지 않고 `interval` 만 지정한다. `absent_status` 는
  `match_is_fail`/`match_is_review` 에서 `pass|review|fail`, `match_is_pass` 에서 `review|fail`; `ios.binary_strings` 의 `scope` 는
  `all|main`; `max_files`·`max_hits` 는 1 이상의 정수, `exts`·`exclude_dirs`·`exclude_prefixes` 는 문자열 목록. 두 grep 플러그인은
  검증기와 런타임 모두 같은 `absent_status` 의미론을 따른다(5절). 흔적이 있어도 약점 부재를 증명하지 못하는 항목(STORAGE-09·AUTH-07·AUTH-09)은
  소스·바이너리 점검 모두 `match_is_review` + `absent_status: review` 로 일치·미일치를 확인필요로 둔다(조각 YAML 주석 참조).
- 기기 속성에 따라 자동 점검이 확인필요(review)를 돌려줄 수 있는 항목은 `hybrid` 로 두고 `howto` 에 점검자가 확정하는 기준을 적는다
  (예: RESILIENCE-15 — userdebug/eng 빌드·에뮬레이터의 jdwp 노출은 DEBUGGABLE 플래그·매니페스트로 확정). 자동 점검이 환경 제약으로
  중단되는 경우는 `howto` 에 대안 절차를 적는다(예: PLATFORM-14 — iOS 17 이상 `ios.screenshot` 미지원 시 pymobiledevice3
  `developer dvt screenshot` 또는 수동 캡처; RESILIENCE-16 — `adb.webview_debug` 는 WebView 화면을 연 상태에서 판정).
- `interval`: 모니터링 성격(로그, 클립보드, 화면, 루팅/계측 상태)은 5–30초, 기기 상태 점검은 30–120초, 정적 분석은 생략(1회).
  플러그인의 `platforms` 가 대상 플랫폼을 포함하지 않는 스펙은 엔진이 예약하지 않으므로(6절) `[android, ios]` 항목에 플랫폼별 주기
  스펙을 함께 두어도 타 플랫폼에서 공회전하지 않는다.
- `timeout`: 플러그인 1회 실행 상한(초, 정수 5–3600, 생략 시 엔진 기본 120). 백엔드 호출 상한의 합보다 크게 잡는다. 명시 대상:
  여러 DB 와 WAL 을 순차로 읽는 `adb.sqlite_scan`(STORAGE-01, 300), 데이터 디렉터리 find 와 외부 저장소 ls 를 수행하는
  `adb.file_permissions`(STORAGE-03, 180), 설치 앱 전체를 조회하는 `ios.jailbreak_detection`(RESILIENCE-02, 180). 검증기는
  범위(5–3600)를, 로더는 하한(5)만 검사한다. `interval` 보다 짧을 필요는 없다(주기는 실행 완료 시점부터 계산).
- check 매핑의 키는 `name`(또는 `check`), `params`, `interval`, `timeout` 만 허용한다(검증기 오류, 오타 방지).
- 후킹·트래픽 스펙(13.9, 13.13): 결과가 스펙 이름으로 저장되므로 항목당 `hook.observe` 1개(여러 스크립트는 `scripts` 목록), `hook.probe` 최대 1개, `flow.*`
  는 이름별 1개만 둔다. `interval`·`timeout` 은 필수이며(`주기 없는 {name} 스펙 → interval {lo} 이상 {hi} 이하 지정`) `hook.*` 는 `interval` 15–30·`timeout`
  30 이하, `flow.*` 는 `interval` 20–60·`timeout` 60 이하(`PERIODIC_RULES`; 내장 체크리스트는 `hook.*` 15·20·30초와 30초, `flow.*` 20·30초와 60초).
  `scripts`/`script` 는 내장 이름(`builtin:` 접두·플랫폼 접미사 보완 허용, 카탈로그에 없으면 `알 수 없는 내장 스크립트 {ref}`; 프로젝트 스크립트 이름은 검증기
  `--scripts-dir`) 또는 `custom/<파일>.js`(경고만)이며 양 플랫폼 항목은 두 플랫폼 스크립트를 함께 적는다(플러그인이 대상 플랫폼 외 스크립트를 조용히 제외하고,
  남는 것이 없으면 그 행은 skip). 우회(`bypass_*`) 스크립트는 `scripts` 에 둘 수 없다(D1). 태그 목록(`fail_tags`·`review_tags`·`pass_tags`·`fail_tags_unless`)은
  지정한 내장 스크립트의 태그 어휘(docs/HOOKS.md 17절, `SCRIPT_TAGS`)와 공통 태그(`sensitive`, `raw`, `unsupported`) 안이어야 하고, `summary_*`·`absent_summary` 는
  `<관찰 사실> → <영향/판단>` 형식으로 `→` 를 포함하며 자리표시자는 `{n} {k} {u} {d} {s} {tags} {apis} {scripts}` 만 쓴다. `args` 는 4 KiB 이하 매핑, `hook.probe`
  의 `script` 는 probe 모드 내장 스크립트. `suspend_on` 은 우회 스크립트의 정확한 이름 또는 fnmatch 글롭(예: `bypass_root_*`). `flow.*` 의
  `session` 은 `current|latest|all|unsessioned|cap-<YYYYmmdd-HHMMSS>|cap-demo`(`SESSION_PARAM_RX`), `flow.pinning` 은 NETWORK-04/05/06 에만 둔다. 판정이 다른
  점검에 있는 항목은 `evidence_only: true` 로 증적만 남기고, 항목은 `method: hybrid` 를 유지한다. 파라미터 키는 5절 로스터의 params 열과 같다.
  분류 순서가 `fail_tags` → `patterns` → `review_tags` → `pass_tags` → `other_status` 이므로 스크립트가 모든 이벤트에 붙이는 기본 태그(`biometric`·`url-handler`·
  `notification`, Keychain 기록의 `keychain`)는 `pass_tags` 를 쓰는 스펙의 `review_tags`·`fail_tags` 에 두지 않고, 조회·등록·설정처럼 판정 근거가 아닌 이벤트는
  `other_status: ignore` 로 제외한다(STORAGE-05·AUTH-04/05·PLATFORM-10; `tests/test_checklist_patterns.py` 가 모든 pass 태그의 도달성을 실제 플러그인으로 확인).
  스크립트 머리말 기본값과 같은 `args` 는 `hooks.params` 를 가리므로 두지 않는다(내장 체크리스트는 `args` 미사용). 스펙 태그를 내며 머리말 `items` 로 항목에
  연결된 내장 스크립트는 플랫폼마다 `scripts` 에 모두 지정한다(`items` 가 비어 있는 이벤트는 스펙 scripts 로 좁힌 버퍼에서만 집계되므로 빠진 스크립트의 관측은
  그 플랫폼에서 영구 미관측: `logging_android` 의 verbose 이벤트는 STORAGE-07·RESILIENCE-13 두 스펙이 함께 지정, 빠진 플랫폼은 검증기 경고).
- 심각도 기준: high = 민감정보 직접 노출, 인증·인가 우회, 통신 보호 부재, 디버그/백업 허용, 원격 코드·명령 실행 가능;
  medium = 보호 메커니즘 부재(난독화·탐지·피닝), 설정 미흡, 과다 권한; low = 모범사례 미준수·정보 노출 가능성;
  info = 인벤토리·환경 정보.
- 플랫폼 특화 항목은 `platform` 을 해당 플랫폼만 지정한다. 양 플랫폼 공통 약점은 하나의 항목에 두고 `howto` 를 플랫폼별로 쓴다.
- `docs/CHECKLIST.md` 는 병합 체크리스트의 생성물이다. YAML 을 바꾸면 `python scripts/export_checklist.py` 로 재생성한다
  (`--check` 가 `tests/test_checklist_patterns.py` 에서 실행되어 최신 여부를 검증).
- Mobile Top 10 2024 매핑 지침: STORAGE→M9(+M1 자격증명), CRYPTO→M10(+M1 하드코딩 키), AUTH→M3(+M1),
  NETWORK→M5, PLATFORM→M4/M8, CODE→M4/M2/M8, RESILIENCE→M7, PRIVACY→M6.
- 플랫폼 상세 점검 코드 (`covers`; 전체 체크리스트는 다음 28개를 모두 포함해야 한다):

| 코드 | 내용 |
|---|---|
| COMMON-01 | 하드코딩 시크릿/API 키/자격증명 (APK/IPA 디컴파일·strings 분석) |
| COMMON-02 | 민감 데이터 평문 저장 (SharedPreferences/UserDefaults, SQLite, 파일) |
| COMMON-03 | 로그·크래시 리포트·클립보드·스크린샷/백그라운드 스냅샷 민감정보 노출 |
| COMMON-04 | 약한 암호 알고리즘(MD5, SHA1, DES, RC4, ECB) 및 하드코딩 키/IV |
| COMMON-05 | TLS 1.2 이상 강제, 인증서 검증 비활성화, Certificate Pinning 구현 및 우회 가능성 |
| COMMON-06 | 인증·세션 관리 (토큰 저장 위치, 만료, 갱신, 서버 측 인가) |
| COMMON-07 | 입력값 검증 (로컬 DB, WebView, Intent/URL Scheme) |
| COMMON-08 | 서드파티 SDK·라이브러리 SCA (알려진 취약점, 악성 여부) |
| COMMON-09 | 디버그 빌드 설정 잔존 |
| COMMON-10 | 프라이버시 정책·스토어 선언과 실제 동작 일치 |
| AND-01 | AndroidManifest.xml: exported 명시·보호, allowBackup/dataExtractionRules, debuggable, networkSecurityConfig |
| AND-02 | Network Security Config: cleartextTrafficPermitted, 사용자 인증서 신뢰, pin-set |
| AND-03 | Android Keystore 사용 및 키 접근 제한 |
| AND-04 | Content Provider/Activity/Service/Broadcast Receiver 노출 및 권한 검증 |
| AND-05 | FileProvider 경로 제한 |
| AND-06 | WebView 설정 (setAllowFileAccess, JavaScript Interface 등) |
| AND-07 | Play Integrity API(SafetyNet) 사용 및 서버 측 검증 |
| AND-08 | 루트 탐지·에뮬레이터 탐지·난독화(R8/ProGuard) |
| AND-09 | targetSdkVersion 최신성 |
| IOS-01 | Keychain 접근성 클래스 (kSecAttrAccessibleWhenUnlockedThisDeviceOnly 등) |
| IOS-02 | Data Protection Class (NSFileProtectionComplete 등) |
| IOS-03 | ATS 활성화 및 NSAllowsArbitraryLoads |
| IOS-04 | 릴리즈 빌드 get-task-allow entitlement 부재 |
| IOS-05 | URL Scheme / Universal Links 보안 |
| IOS-06 | App Attest(DeviceCheck) 사용 및 서버 측 검증 |
| IOS-07 | Privacy Manifest 및 Required Reason API 선언 일치 |
| IOS-08 | 백그라운드 스냅샷 마스킹 (UIApplicationUserDidTakeScreenshotNotification 등) |
| IOS-09 | 탈옥 탐지 구현 |

## 5. 플러그인 API 와 로스터

플러그인은 `@register("name", "설명", ("android",))` 로 등록된 함수 `fn(ctx: CheckContext, params: dict) -> CheckResult`.
`ctx.target`(Target), `ctx.item`, `ctx.state`(항목·플러그인별 영속 dict; JSON 직렬화 가능한 값은 state.json 의 `plugin_state` 에
저장되어 재시작 후 복원되고 `pending` 초기화 시 비워짐), `ctx.adb`(Android 백엔드), `ctx.ios`(iOS 백엔드), `ctx.evidence_dir`,
`ctx.log(msg, level)`(엔진이 항목 ID 를 바인딩해 로그 이벤트의 `item` 에 실림 → 로그 패널에서 항목으로 이동 가능),
`ctx.cancel_event`/`ctx.cancelled()`(엔진이 시간 초과·종료 시 설정하는 협조 중단 신호; 스레드는 강제 종료되지 않으므로 긴 반복·대기를
수행하는 플러그인은 주기적으로 확인해 조기 반환). `checks.base.is_device_check(name)`: adb.*·hook.* 전부(`DEVICE_PLUGIN_PREFIXES = ("adb.", "hook.")`)와 `ios_dynamic` 모듈의 ios.* 가
기기 플러그인이며, 엔진은 기기 연결 해제 중 이들의 실행을 보류한다(`hook.*` 는 후킹 서비스가 도달 가능하면 실행, `Engine._deferred_now`; `flow.*` 는
호스트 측). `ctx.hooks`(후킹 서비스)와 `ctx.traffic`(트래픽 서비스)은 없으면 None 이며 `hook.*`/`flow.*` 가 덕 타이핑으로 읽는다.
`checks.base.evidence_relpath(evidence_dir, path)` 는 증적 파일의 POSIX 상대 경로를 만든다(`ios_dynamic._evidence_relpath` 는 별칭). `CheckInfo.platforms` 는 스케줄러의 플랫폼 필터에 쓰인다.
결과 헬퍼: `passed/failed/review/skipped/errored(summary, evidence, **data)`.
공통 유틸: `checks.adb.scan_sensitive(text, patterns)`, `SENSITIVE_PATTERNS`, `checks.base.mask`, `checks.source_grep.iter_files/grep_dir`.
전제 조건 미충족(입력 경로 없음, 플랫폼 불일치)은 `skipped`, 도구·기기 오류는 `errored`, 접근 불가로 판단 불가면 `review`.
증적(evidence)은 사람이 읽는 한 줄 문자열 목록이며 민감값은 `mask()` 로 가린다. 요약(summary)은 `<관찰> → <영향>` 형식.
`source.grep`·`ios.binary_strings` 는 체크리스트 요약에 판단 절(→)이 없으면 `checks.base.ensure_judgement` 로 모드별 기본 판단 절을
덧붙인다(기존 화살표는 중복하지 않음). 결과의 `ts` 는 엔진이 실행 완료 시각으로 채운다.

| 플러그인 | 플랫폼 | 입력 | params | 결과 규칙 | 상태 / 담당 |
|---|---|---|---|---|---|
| manifest.debuggable | android | manifest/apk | - | debuggable=true → fail | 완료 |
| manifest.allow_backup | android | manifest/apk, source_dir(res/xml) | - | allowBackup=false → pass; true/미지정+규칙 없음 → fail; targetSdk≥31 이고 dataExtractionRules/fullBackupContent 있으면 규칙 파싱 후 exclude 목록과 함께 review | 확장 / android |
| manifest.cleartext | android | manifest/apk | - | usesCleartextTraffic=true → fail; cleartext 미지정·NSC 없음이면 targetSdk<28 → fail, targetSdk 미확인(apktool.yml/build.gradle 없음) → review; NSC 있음 → review(cleartextTrafficPermitted 값은 manifest.nsc 가 판정); 그 외(targetSdk≥28 또는 usesCleartextTraffic=false) → pass | 완료 |
| manifest.nsc | android | manifest/apk + source_dir 의 res/xml/<nsc>.xml | - | cleartextTrafficPermitted=true → fail; 비디버그 trust-anchors 에 `certificates src="user"` → fail; pin-set 만료 → fail; debug-overrides → review; NSC 미사용 → review; 이상 없음 → pass (pin-set 유무를 evidence 에 기재) | 완료 |
| manifest.exported | android | manifest/apk | - | exported 판정은 명시 속성, intent-filter 암시, provider 의 targetSdk<17 기본 exported 규칙(런처 액티비티 제외). 권한 보호 없는 exported 컴포넌트(provider 는 read/write 중 한쪽만 보호 포함) → fail; `<permission>` protectionLevel normal/dangerous 로만 보호 → fail; provider grantUriPermissions + pathPattern ".*" → fail; 모두 signature 권한 보호(외부 정의 권한은 확인 필요 표기) → review; 없음 → pass | 완료 |
| manifest.fileprovider | android | manifest/apk + res/xml | - | `<root-path>` → fail; 광범위 `external-path/files-path path="."` → review; provider exported=true → fail; 미사용 → pass | 완료 |
| manifest.permissions | android | manifest/apk | extra_dangerous(list[str]; `android.permission.` 접두 생략 가능) | Android 14 기준 런타임 dangerous 권한(READ_MEDIA_*, NEARBY_WIFI_DEVICES, BLUETOOTH_ADVERTISE, BODY_SENSORS_BACKGROUND, ACTIVITY_RECOGNITION, UWB_RANGING 등 포함)·특수 권한·extra_dangerous 일치 → review(증적에 런타임/특수/extra 구분); 없음 → pass | 완료 |
| manifest.deeplinks | android | manifest/apk | - | 딥링크 핸들러 목록(autoVerify 여부) → review; 없음 → pass | 완료 |
| manifest.target_sdk | android | manifest/apk | min_target(기본 33) | targetSdk < min_target → fail; targetSdk 미확인 → review; 그 외 pass | 완료 |
| source.grep | 공통 | source_dir | patterns, exts, mode(match_is_fail/review/pass), fail_summary, pass_summary, absent_status(모든 모드: fail/review 모드 pass(기본)·review·fail, pass 모드 review(기본)·fail), absent_summary, max_hits(50), max_files(500,000), exclude_dirs(트리 어디서나 제외할 디렉터리 이름), exclude_prefixes(루트 기준 POSIX 경로 접두사, 예: sources/kotlin), root | 일치 시 모드별 fail/review/pass, 미일치 시 absent_status(fail/review 모드는 absent_summary 없으면 pass_summary 사용). 요약에 → 가 없으면 기본 판단 절 추가. 증적은 `[설명] 상대경로:줄번호: 내용`(ios.binary_strings 의 `[설명] <바이너리>: <발췌>` 와 같은 형식, 허용 화살표는 → 뿐) 이며 발췌문의 시크릿 형태 값(API 키·토큰·`password=값`)은 `secrets.redact_secrets` 로, 시크릿 변수에 할당된 따옴표 리터럴(`DES_KEY = "..."`)은 엔트로피와 무관하게 `mask()` 로 가린다(`source_grep.redact_hit`; 식별자 형태·자리표시자 값은 유지). max_files 초과 시 일부 점검임을 요약·증적에 표기하고 일치가 없으면 review. 잘못된 absent_status·정규식 → error; source_dir 없음·patterns 비어 있음 → skip | 완료 |
| source.obfuscation | android | source_dir | threshold(0.3) | 짧은 식별자 비율로 난독화 추정 | 완료 |
| source.sdk_inventory | 공통 | source_dir / app_dir | max_items | 서드파티 SDK·프레임워크 목록 → review(정보) | 완료 |
| secrets.scan | 공통 | source_dir, apk, ipa/app_dir | root, include_archives(true), max_hits, min_entropy(3.5), extra_patterns | 시크릿 패턴·엔트로피 탐지 → fail; Firebase 공개 설정 식별자(google-services.json/GoogleService-Info.plist 의 Google API 키, Realtime Database URL)만 → review; 없음 → pass; 파일 수 상한 도달 시 미탐지 → review; 입력 없음 → skip; 압축 파일 열기 실패 → error | 완료 |
| sca.osv | 공통 | apk(META-INF/*.version, maven pom.properties), gradle.lockfile/build.gradle, Podfile.lock, Package.resolved | offline(false), timeout(20) | OSV 취약점 발견 → fail; 없음 → pass; 네트워크 실패 → review(인벤토리 첨부); 인벤토리 없음 → skip | 완료 |
| net.tls_scan | 공통 | api_hosts | hosts | TLS1.0/1.1 허용·인증서 만료 임박 → fail; 연결 불가 → review | 완료 |
| adb.device_info | android | 기기 | - | ro.product.model·ro.build.version.release/sdk·ro.build.type·ro.build.tags·ro.debuggable 와 앱 pid → review(정보, 판정 없음); getprop 전부 실패 → error. 체크리스트 항목에 바인딩되지 않는 진단용 플러그인이며 엔진이 시작·재연결 시 1회 실행해 `snapshot["environment"]` 로 노출(6절) | 완료 |
| adb.debuggable | android | 기기 | - | 패키지 flags 의 DEBUGGABLE → fail(jdwp 노출 여부 병기); DEBUGGABLE 없이 `adb jdwp` 에 앱 pid 노출: user 빌드(ro.debuggable=0) → fail, ro.debuggable=1·userdebug/eng → review(기기 속성에 의한 노출, user 빌드 기기에서 재점검), 빌드 속성 미확인 → review; flags 조회 실패 → review; 플래그 없음·jdwp 미노출 → pass. jdwp 미지원 백엔드·조회 실패는 증적에 기록하고 플래그로만 판정 | 완료 |
| adb.allow_backup | android | 기기 | - | ALLOW_BACKUP 없음 → pass; ALLOW_BACKUP + (targetSdk<31 또는 DEBUGGABLE) → fail(adb backup 추출 가능, 원인 병기); ALLOW_BACKUP + targetSdk≥31 비디버그 → review(adb backup 비대상, 클라우드 백업·D2D 전송 범위는 manifest.allow_backup 의 dataExtractionRules 로 확인); targetSdk 미확인 → review; flags 조회 실패 → review | 완료 |
| adb.root_detection | android | 기기 | - | 루팅 흔적 + 앱 실행 중 → fail; 비루팅 → review | 완료 |
| adb.frida_detection | android | 기기 | - | frida/xposed 흔적 + 앱 실행 중 → fail; 흔적 없음 → review | 완료 |
| adb.emulator_detection | android | 기기 | - | 에뮬레이터(ro.kernel.qemu, goldfish/ranchu) + 앱 실행 중 → fail; 실기기 → review | 완료 |
| adb.flag_secure | android | 기기 | strict_windows(false) | 판정 창은 포커스 창(mCurrentFocus)과 `ty=BASE_APPLICATION` 창. 판정 창 중 SECURE 창이 하나라도 있으면 pass(캡처 차단), 모두 미설정 → fail, flags 해석 불가 → review; Splash Screen·Dialog·SurfaceView 자식 창은 "정보(판정 제외)" 로만 기록. `strict_windows: true` 면 패키지의 모든 창을 개별 판정(하나라도 미설정이면 fail). 앱 창 없음 → review | 완료 |
| adb.logcat_sensitive | android | 기기 | patterns, initial_lines(500), keep(30) | 앱의 모든 pid 를 `--pid` 로 스캔(커서 `-T`, 경계 라인 중복 제거)하여 민감 패턴 누적 → fail; 앱 미실행(pid 없음) → review(이미 누적 탐지가 있으면 fail 유지); ps/pidof 조회 실패·모든 pid 의 logcat 실패 → error; 없음 → pass | 완료 |
| adb.prefs_plaintext | android | 기기 | patterns | run-as/su 로 `find shared_prefs files -type f -size -200k`(재귀, 최대 40개) 열람. DataStore(`files/datastore/*.preferences_pb`) 는 exec-out 으로 protobuf 를 읽어 키·값으로 해석. 민감 값 패턴 일치 또는 강한 민감 키(키 이름+값 형태) → fail; 약한 키 이름만 일치 → review; 접근 불가 → review; 없음 → pass(DB 는 adb.sqlite_scan). 증적 첫 줄에 접근 방식·Android 사용자 | 완료 |
| adb.sqlite_scan | android | 기기 | patterns, max_bytes(5MB), include_wal(true) | `exec-out run-as/su head -c max_bytes databases/<db>`(최대 10개) 바이트 스캔(민감 패턴, CREATE TABLE 민감 컬럼) → fail. include_wal 이면 같은 이름의 `<db>-wal` 프레임(체크포인트 전 최근 기록)을 본문과 합쳐 스캔하고 증적에 "WAL N개 포함 스캔" 표기. exec-out 은 종료 코드를 전달하지 않으므로 읽은 바이트가 오류 문구(`read_failure_text`: Permission denied, su -c 이중 인용, run-as 오류)면 "읽기 실패" 로 기록해 전부 실패 → error, 일부 → review; SQLite 헤더 없는 파일 → review(SQLCipher·비 SQLite 형식 수동 확인, pass 아님); 접근 불가 → review; DB 없음 → pass | 완료 |
| adb.file_permissions | android | 기기 | - | 앱 데이터 디렉터리(`/data/user/<u>/<pkg>`) 의 world-readable/writable 파일(find -perm, 미지원 시 ls -lR) → fail; 외부 저장소(`/storage/emulated/<u>/Android/...`) 앱 파일 목록 → review; 접근 불가 → review | 완료 |
| adb.clipboard | android | 기기 | patterns, keep(20) | `dumpsys clipboard` 텍스트 항목 민감 패턴 누적 → fail(같은 내용은 재집계 제외: 모든 항목과 소유 패키지의 해시로 변경 판정); Android 12 이상에서 내용이 길이로 치환된 출력(`{T:12}`, 숫자만) → review(Frida 로 ClipboardManager.setPrimaryClip 후킹 또는 기기에서 직접 확인); HTML·URI·Intent 항목만 → review; 비어 있음 → pass; 접근 불가 → review | 완료 |
| adb.screenshot | android | 기기 | keep(20) | `exec-out screencap -p` 를 evidence_dir/screenshots/<pkg>_<시각>.png 에 저장(PNG 매직 검사, 최근 keep 개 보관) → review(경로 기재, `data.files` 에 상대 경로); evidence_dir 미설정 → skip | 완료 |
| adb.proxy_settings | android | 기기 | - | 전역 프록시(`settings get global http_proxy` 등)와 네트워크별 프록시(`dumpsys connectivity` 의 LinkProperties HttpProxy, `dumpsys wifi` 의 HTTP proxy/PAC) 를 모두 조회해 둘 다 없을 때만 "미설정(전역·네트워크별 모두 없음)"; 사용자 CA(`/data/misc/user/<u>/cacerts-added`) 는 adb root 또는 su 기기에서만 목록화, 비루팅은 "비루팅: 확인 불가" → review(정보; data.proxy 에 대표 host:port) | 완료 |
| ios.device_info | ios | 기기 | - | ideviceinfo 기기 정보(ProductType/ProductVersion/PasswordProtected 등, 식별자는 mask)와 설치 앱 목록의 대상 앱 버전 → review(정보, 판정 없음); 앱 미설치 → review; 설치 앱 목록 조회 실패 → review; ideviceinfo 실패 → error. 체크리스트 항목에 바인딩되지 않는 진단용 플러그인이며 엔진이 시작·재연결 시 1회 실행해 `snapshot["environment"]` 로 노출 | 완료 |
| ios.syslog_sensitive | ios | 기기 | patterns, seconds(4), keep(30) | idevicesyslog 표본(프로세스명 필터, 접두 일치인 `-p` 결과를 프로세스명 정확 일치로 후처리)에서 민감 패턴 누적 → fail. 도구 상태 줄(`[connected]`, `[connected:UDID]`, `[disconnected...]`, libimobiledevice 1.3.0 형식 포함)은 스캔 라인에 세지 않음. 값 부분이 unified logging 마스킹 토큰(`<private>`, `<mask.hash: '...'>`)뿐인 일치는 hit 에서 제외하고 `private_hits` 로 누적(증적 "비공개(<private>) 마스킹 N건"); 실제 값 일치 0 이고 마스킹만 있으면 review(로깅 프로파일 설치 후 재점검); 누적 스캔 라인 0 → review(판정 보류); 없음 → pass; 표본 수집 실패 → error | 완료 |
| ios.jailbreak_detection | ios | 기기 | seconds(2) | 설치 앱 목록(`ideviceinstaller`, 120초 캐시)의 탈옥 스토어·도구 흔적: 번들 ID 사전(Cydia·Sileo·Zebra·Dopamine·unc0ver·Odyssey·Taurine·Chimera·Electra·palera1n·Filza·NewTerm 등) 일치, 번들 ID 토큰(cydia·sileo·dopamine·undecimus·unc0ver·taurine·palera1n 등; `jailbreak` 일반 명사 토큰은 제외), 표시명은 고유명(cydia·sileo·dopamine·unc0ver·taurine·palera1n·checkra1n·filza·newterm)만 인정(zebra·odyssey·chimera·electra 는 번들 ID 일치만). TrollStore 등 사이드로드 도구는 "사이드로드 도구(비탈옥)" 로 표기하고 탈옥 판정에서 제외(`data.sideload`). 흔적 + 앱 로그 활성(상태 줄 제외) → fail; 흔적 없음 → review; 흔적 있으나 프로세스명 미확정 → review; 로그 표본 수집 실패 → review; 흔적 있고 앱 로그 미관측 → review; 설치 앱 목록 조회 실패 → error | 완료 |
| ios.screenshot | ios | 기기 | keep(20) | 기기 ProductVersion 을 먼저 확인해 iOS 17 이상이면 review("iOS 17 이상은 libimobiledevice screenshotr 미지원(personalized DDI + RSD 터널 필요) → pymobiledevice3 developer dvt screenshot 또는 수동 캡처") 를 1회 기록하고 `ctx.state["unsupported"]` 로 재시도를 중단(항목 초기화 전까지 같은 결과, 경고 로그 1회); 16 이하는 idevicescreenshot(strict 실행, "Screenshot saved" 또는 파일 존재 확인) → evidence_dir/screenshots/ios_<시각>_<n>.png (keep 개 보관, `data.files`) → review; DDI 오류 문구가 나오고 버전 재확인이 17 이상이면 같은 중단 처리, 그 외 실패 → error(DDI 마운트·페어링 안내) | 완료 |
| ios.plist_ats | ios | app_dir/ipa Info.plist (+ PlugIns/*.appex) | - | NSAllowsArbitraryLoads=true → fail. 단 `NSAllowsArbitraryLoadsInWebContent`/`NSAllowsArbitraryLoadsForMedia`/`NSAllowsLocalNetworking` 중 하나라도 있고 MinimumOSVersion 이 10 이상(또는 미지정)이면 iOS 10 이상에서 값이 무시되므로 정보 줄로 강등하고 세부 키만 판정(MinimumOSVersion < 10 일 때만 fail 유지); InWebContent/ForMedia=true → review; 예외 도메인 insecure HTTP/TLS<1.2 → fail; ForwardSecrecy=false → review; 미설정 → pass. 앱 확장 Info.plist 도 같은 규칙으로 평가해 최악 상태로 집계 | 완료 |
| ios.plist_url_schemes | ios | Info.plist + entitlements | - | CFBundleURLTypes·associated-domains 목록 → review; 없음 → pass | 완료 |
| ios.entitlements | ios | entitlements(extra.entitlements > 실행파일 코드서명 blob > embedded.mobileprovision; 앱 확장 포함) | check: get-task-allow / data-protection / app-attest / summary | get-task-allow=true → fail, 아니면 pass; data-protection 미설정·CompleteUntilFirstUserAuthentication → review, Complete/CompleteUnlessOpen → pass, NSFileProtectionNone → fail; app-attest 환경 없음 → review, 있음 → review(서버 검증 확인); summary → review(정보, 비공개 entitlement 표기); entitlements 미추출 → review. 앱 확장별 결과를 라벨과 함께 병기하고 최악 상태로 집계 | 완료 |
| ios.privacy_manifest | ios | app_dir (+ PlugIns/*.appex) | - | PrivacyInfo.xcprivacy 없음: 실행파일(앱 확장 포함) 문자열에서 Required Reason API 심볼군(파일 타임스탬프·시스템 부팅 시각·디스크 공간·활성 키보드·UserDefaults) 사용 흔적이 있으면 fail(사유 선언 누락), 없으면 review(선언 의무 여부 확인); 있음 → NSPrivacyTracking/TrackingDomains/수집 데이터 유형·사용 설명 키·선언 API 카테고리와 실행파일 심볼 대조 목록과 함께 review(불일치 플래그 병기) | 완료 |
| ios.binary_protections | ios | 실행파일(Mach-O, fat 포함; 앱 확장 실행파일 포함) | - | PIE 없음 → fail; 스택 카나리 심볼(`___stack_chk_fail`/`___stack_chk_guard`) 없음 → fail, 단 Swift 전용 바이너리(`_swift_release` 참조 있고 `_objc_release` 없음)는 swiftc 가 카나리 참조를 보장하지 않으므로 review(C/ObjC 혼재 여부 확인); ARC 없음(ObjC·Swift 런타임 참조 모두 없음) → review; Swift 런타임만 참조 → Swift ARC 로 간주; 암호화 여부(cryptid)·RESTRICT 세그먼트는 evidence. 앱 확장 실행파일도 같은 규칙으로 판정해 합산 | 완료 |
| ios.binary_strings | ios | 실행파일(+Frameworks, +PlugIns/*.appex 실행파일과 확장 내부 Frameworks) 문자열 | patterns, mode, fail_summary, pass_summary, absent_status(모든 모드, source.grep 과 동일: fail/review 모드 pass(기본)·review·fail, pass 모드 review(기본)·fail), absent_summary, max_hits, scope(all 기본: 주 실행파일 + Frameworks 바이너리 + 앱 확장 바이너리 / main: 주 실행파일(CFBundleExecutable)만; 그 외 값 → error) | 일치 시 모드별 fail/review/pass, 미일치 시 absent_status(fail/review 모드는 absent_summary 없으면 pass_summary 사용, pass 모드는 absent_summary 사용)와 요약 판단 절 보강(`checks.base.ensure_judgement`)은 source.grep 과 동일. 증적은 `[설명] <바이너리>: <발췌>` 이고 마지막 줄에 "범위: 메인 실행 파일 (...)" 또는 "범위: 전체 바이너리 N개 (...)" 기재(미일치 시에도 범위 줄 유지), 발췌문의 시크릿 형태 값은 redact_secrets 로 마스킹. 모든 아키텍처가 FairPlay 암호화(cryptid=1) → review(복호화 IPA 로 재점검); 잘못된 absent_status·scope·정규식 → error; 실행파일 없음·patterns 비어 있음 → skip | 완료 |
| ios.bundle_inventory | ios | app_dir | - | Frameworks 목록, PlugIns(앱 확장) 목록, 프로비저닝 프로파일 유형(development/ad-hoc/enterprise/App Store), 잔존 디버그 파일 → review(정보) | 완료 |
| adb.webview_debug | android | 기기 | - (interval 만 지정) | `/proc/net/unix` 의 DevTools 추상 소켓(`@webview_devtools_remote_<pid>`, `@chrome_devtools_remote`) 중 앱 pid(`target.extra.user` 반영)의 소켓이 있으면 fail(`setWebContentsDebuggingEnabled(true)` 잔존 → chrome://inspect 로 WebView 콘텐츠·JavaScript·쿠키 검사 가능); 증적으로 `adb forward tcp:<빈 포트> localabstract:<소켓>` 후 `http://127.0.0.1:<포트>/json` 의 페이지 url·title·type(최대 10개)을 기록하고 forward 를 제거(페이지 조회 실패는 사유만 기록, 판정 불변). 다른 프로세스의 소켓은 정보로만 기록. 앱 미실행 → review(WebView 화면을 연 상태로 재점검); /proc/net/unix 를 읽지 못함 → review; 앱 pid 소켓 없음 → pass; ps/pidof 실패 → error | 완료 |
| hook.observe | 공통 | 후킹 서비스 세션 버퍼(`scripts` 로 지정한 내장·프로젝트 스크립트의 이벤트, 복원 이벤트 포함) | scripts \| script(하나 필수), args, fail_tags, review_tags, pass_tags, fail_tags_unless, patterns, pattern_status(fail), other_status(review), absent_status(review), absent_summary, summary_fail, summary_review, summary_pass, min_session_seconds(120), duration(0), keep(30), evidence_only(false), suspend_on | 13.9: 이벤트별 finding > fail_tags(세션에 fail_tags_unless 태그가 있으면 review) > patterns > review_tags > pass_tags > other_status, 행 판정 = 항목 verdict 상태와 분류 결과의 최악값 fail > review > pass(더 나은 verdict 는 증적 줄, B66); 분류된 이벤트가 없으면 부착 min_session_seconds 이상·세션 이벤트 1건 이상일 때 absent_status, 아니면 review; evidence_only → 항상 review; 미부착·빈 버퍼 → skip; 서비스 오류 → error; 시작 직후 종료·우회 적용 중 → review | 완료 / hooks |
| hook.probe | 공통 | 후킹 서비스 + 프로브 스크립트(`hook_detection_probe_<platform>`) | script, targets, grace_seconds(20), delay_seconds(120), auto_load(false), keep | 미적용 → review(프로브 실행 안내); auto_load 면 probe_gate 와 delay_seconds 충족 뒤 1회 적용 요청; 적용 뒤 grace_seconds 안 세션 종료 → pass(방어 대응 관측), 콜백 데이터 수신 → fail(런타임 무결성 검증 부재), 대상 API 미호출 → review | 완료 / hooks |
| flow.cleartext | 공통 | 트래픽 서비스, 선택 세션의 귀속 플로우 | 공통 session(current), first_party_hosts, ignore_hosts, min_attribution, include_os_noise(false), keep(30), evidence_only(false) + include_websocket(true), include_non_http(true), allow_hosts_cleartext | 13.13: 앱 귀속 평문(http·ws·비TLS TCP) → fail; 귀속 낮음·허용 목록 호스트만 → review; OCSP·CRL·인증서 배포 요청은 판정 제외(`counts.pki`, 증적 줄); 전부 TLS → pass; 플로우 미수신·점검자 세션 없음 → skip; 선택 세션 귀속 0건 → review | 완료 / flows |
| flow.tls | 공통 | 같음 (`tls_floor_lowered` 세션) | 공통 + min_version(TLSv1.2), weak_ciphers, require_lowered(true) | 하향 세션의 클라이언트 구간 TLS1.0/1.1 → fail; 하향 세션 없음·취약 암호군·협상 정보 0건 → review; 하향 상태에서도 전부 TLS1.2 이상 → pass; 서버 구간 레거시 TLS 는 별도 줄 | 완료 / flows |
| flow.pinning | 공통 | 같음 (항목 단계의 `ca_trust` 세션) | 공통 + ca_trust(auto), require_ca_trust_known(true), treat_third_party(ignore), pin_failure_patterns | 13.13 행렬: 1차 도메인 복호화 → 단계별 fail(하위 단계 결함은 상위 항목에 파생 fail), 핸드셰이크 실패만 → pass(단계에 따라 상위 review), 혼재·미관측·귀속 낮음·우회 적용 중·신뢰 단계 unknown·단계 세션 없음 → review; `data.pinning_by_session` | 완료 / flows |
| flow.sensitive | 공통 | 같음 | 공통 + patterns, pii_markers, fail_on_third_party(false), scan_responses(true), scan_binary | 입력 마커 평문·URL 쿼리 전송 → fail; 제3자 호스트 마커 전송 → fail(옵션); 개인정보·자격증명 패턴 전송 → review(바이너리 추출만이면 review 상한); 마커 설정 후 미검출 → pass; 마커 미설정 → review(입력 마커 미설정, SEM-14) | 완료 / flows |
| flow.session | 공통 | 같음 | 공통 + token_params, jwt_max_age_hours(24), logout_paths, cookie_names | URL 쿼리 토큰·JWT alg=none 수락 → fail; Basic 인증·쿠키 속성 누락·JWT 만료 부재/초과·no-store 부재·로그아웃 뒤 재사용(AUTH-08) → review; 이상 없음 → pass | 완료 / flows |
| flow.hosts | 공통 | 같음 | 공통 + tracker_list, declared_domains, consent_marker | 추적 도메인 미선언(iOS PRIVACY-10, 추적 목록 있을 때) → fail; 호스트 분류 요약·동의 전 접속 → review; 전부 선언 또는 추적 도메인 접속 없음 → pass | 완료 / flows |
| flow.update | 공통 | 같음 | 공통 + version_fields, response_fields, absent_status(review), min_session_seconds(120) | 요청 버전 필드 또는 버전·설정 경로 + 업데이트 응답 필드 관측 → pass 증적(강제성은 응답 변조 후 재진입으로 확정); 버전·설정 경로에 요청 필드만 → review(응답 미관측 후보, B74); 미관측 → absent_status | 완료 / flows |

iOS 번들 해석: `checks/ios_static.py` 의 `resolve_bundle(ctx)` 가 `target.app_dir` 또는 `target.ipa`(evidence_dir/ipa/ 에 1회 추출, mtime 캐시)
에서 `.app` 을 찾아 `BundleInfo(app_dir, info_plist, executable, entitlements, entitlements_source, mobileprovision,
privacy_manifest, frameworks)` 를 돌려준다. Info.plist 는 `plistlib`(바이너리/XML). entitlements 는 실행파일 바이트에서
`<?xml ... <plist ... </plist>` 블록 중 `application-identifier` 를 포함하는 것을 우선, 없으면 embedded.mobileprovision 의
`<plist>...</plist>` 구간을 추출해 `Entitlements` 를 읽는다.

Android 공통 규칙(`checks/adb.py`, `android_extra.py`, `android_manifest.py`):
- 다중 사용자: 모든 adb 플러그인은 `resolve_user(ctx, adb)` 로 Android 사용자 id 를 정한다(`target.extra.user` > `pm list packages --user`
  탐지(0 → 나머지 사용자, 사용자 목록 조회 실패 시 0·10) > 기본값 0). 데이터 디렉터리 `/data/user/<u>/<pkg>`(0 은 `/data/data/<pkg>`),
  `run-as --user <u>`, `pm path --user <u>`, 외부 저장소 `/storage/emulated/<u>`, 사용자 CA `/data/misc/user/<u>/cacerts-added`,
  `ps -A` 의 USER 열(`u<u>_a...`) 로 pid 를 사용자별로 거른다. 증적 첫 줄에 "Android 사용자 <u>(출처)" 를 적는다.
- 데이터 디렉터리 접근 순서: `run-as <pkg>`(debuggable) → adb root 셸(uid 0) → `su -c` → `su 0 sh -c`, 성공 표식 `__XRAYGUN_OK__`.
  파일 바이트 읽기(`read_data_file`)는 `adb exec-out` 이며, adb 클라이언트가 첫 인자 이후를 각각 작은따옴표로 인용하므로 `_read_args` 는
  인자를 원문으로 넘기고 `su -c` 의 명령 문자열 안에서만 경로를 인용한다(이중 인용 금지: Magisk 기기의 거짓 양호 원인). exec-out 은
  원격 종료 코드를 전달하지 않고 기기 stderr 가 stdout 에 합류하므로 호출자는 `read_failure_text`(1 KB 이하 출력에 `head:`/`cat:`/`sh:`/
  `run-as:`/`su:` 접두 또는 Permission denied/No such file/not found/inaccessible 어구)로 읽기 실패를 판정한다. `head -c` 미지원
  toolbox 는 `cat` 으로 재시도.
- `Adb.run/shell/logcat/jdwp` 는 기기 출력을 호스트 로케일과 무관하게 UTF-8 로 디코딩한다(`errors=replace`). `Adb.available()` 은
  `adb get-state` 로 미승인·2대 이상("기기 2대 이상 연결 → target.device 에 adb 시리얼 지정 필요")·미연결을 구분한다.
- 매니페스트: `load_manifest` 가 `target.manifest`(디코딩 XML) 또는 `target.apk` 의 base 매니페스트에 `target.extra.manifests` 의
  feature split 매니페스트를 병합한다(컴포넌트는 (종류, 이름) 기준 base 우선, 권한·선언 권한 합집합; 경로 없음 → error). 결과는
  (경로, mtime) 기준으로 플러그인 상태에 캐시되며 `source` 에 "(+split manifest N개)" 를 표기한다.
- 보조 함수: `pull_apk(adb, pkg, dest_dir, user) -> list[path]`(`pm path [--user u]` 의 base.apk 와 split 모두, basename 중복은
  `N_` 접두), `base_apk(paths)`(이름으로 식별, 출력 순서 비의존), `is_config_split(path)`(`split_config.*` = ABI·언어·밀도 split, 코드
  없음), `list_packages(adb, third_party, user)`·`package_versions(adb)`(`pull --list`), `build_artifact(adb, pkg, paths, user)`
  (artifact.json 내용: package, path(base), sha256, size, version/version_name/version_code/min_sdk/target_sdk/debuggable(`dumpsys
  package`), signer(`apksigner verify --print-certs`, 미설치면 notes), splits[{path, name, sha256, size, config_split}], user,
  device, collected_at, notes), `decompile(apk, out_dir, label) -> dict`(apktool → `<out>/apktool_<label>/AndroidManifest.xml`,
  jadx → `<out>/jadx_<label>/sources`; 도구 없으면 안내 문자열).

iOS 공통 규칙(`checks/ios.py`, `ios_dynamic.py`, `ios_static.py`):
- `Ios.available()` 은 `idevice_id -l` 결과가 비어 있으면 미연결, UDID 지정 시 목록 포함 여부, UDID 미지정 + 2대 이상이면
  "기기 2대 이상 연결 → target.device 에 UDID 지정 필요" 로 실패(Android 와 동일한 차단).
- `Ios.run(tool, args, strict=)`: 비정상 종료는 strict 이면 무조건, 아니면 stdout 이 비어 있을 때 IosError. `ideviceinfo`·
  `idevicescreenshot` 은 오류 문구를 stdout 으로 내므로 strict 로 호출하고 stdout+stderr 를 오류 문구에 포함한다. `screenshot()` 은
  "Screenshot saved" 메시지 또는 파일 존재를 확인한다.
- `ideviceinstaller` 구문: 첫 호출 시 `--help` 출력에 `COMMANDS:` 가 있으면 1.2.0 이후 명령 구문(`[-u UDID] list --user|--system|--all
  [--xml]`), 없으면 1.1.x 옵션 구문(`-l -o <option> [-o xml]`) 을 쓰고 인스턴스에 캐시한다. XML 우선, 실패 시 텍스트 출력(머리글 행의
  열 이름으로 해석, 머리글 없는 2열은 CFBundleVersion). 둘 다 실패하면 두 오류를 담은 IosError. 결과는 option 별 120초 캐시.
- `syslog_sample(seconds, process)`: 도구 상태 줄(`[connected]`, `[connected:UDID]`, `[disconnected...]`; `SYSLOG_STATUS_RX`)을 제거하고,
  `-p` 미지원 구버전은 전체 로그를 로컬 필터, 지원 버전도 접두 일치이므로 프로세스명 정확 일치로 후처리한다. 상태 줄만 남거나 조기
  종료·stderr 오류만 있으면 IosError.
- 앱 확장: `load_bundle` 이 `PlugIns/*.appex` 를 같은 방식으로 해석해 `BundleInfo.extensions`(각각 `label`="PlugIns/X.appex") 에
  담는다. `scan_targets(scope=all)` 은 주 실행파일 + Frameworks + 확장 실행파일 + 확장 내부 Frameworks(라벨 `PlugIns/X.appex/...`),
  `main` 은 주 실행파일만. plist_ats·entitlements·privacy_manifest·binary_protections 는 `_with_extensions` 로 확장별 결과를 라벨과
  함께 증적에 병기하고 최악 상태(fail > review > error > pass)로 집계하며 `data["extensions"]` 에 확장별 {status, summary, ...} 를 둔다.

시뮬레이션 백엔드: `DemoAdb(seed, clipboard_redacted, webview_debug)`(`checks/demo.py`)와 `DemoIos`(`checks/ios.py`)는 모든 명령에 대해
그럴듯한 응답을 돌려주며 일부 상태를 20초 주기로 바꾼다. 실기기 동작을 재현한다: 사용자 0·10(업무 프로필 전용 앱) 설치 목록과
`pm list users`, `<db>-wal` 프레임에만 있는 레코드, DataStore protobuf, Android 12 이상 클립보드 길이 치환 출력(`clipboard_redacted`),
`/proc/net/unix` 의 DevTools 소켓과 `adb forward` 스텁 HTTP 서버(`/json`), `dumpsys connectivity/wifi` 의 네트워크별 프록시,
idevicesyslog 1.3.0 형식 상태 줄과 `<private>` 마스킹 줄. 테스트의 FakeAdb/StubIos 와 가짜 idevice*/apktool/jadx 셸 스크립트도 같은
형식을 모사한다. 픽스처는 시뮬레이션에서 양호·취약·확인필요가 고르게 나오도록 구성한다.

## 6. 엔진 / API / 클라이언트

- 엔진 이벤트(JSON): `{"type":"snapshot", project, target, backend, checklist{name,version,groups}, standards{ID:{title,url}}, items[], summary,
  device{connected, detail, since}, environment, artifact, engine{max_parallel, device_poll, watch_inputs, watch_mode, hooks, traffic}, hooks, traffic, logs[], ts, seq}`,
  `{"type":"item", ts, item, summary}`, `{"type":"log", log{ts,level,msg,item,category}}`, `{"type":"device", device{connected, detail, since}, ts[, environment]}`
  (연결 상태가 바뀔 때(첫 확인 포함) 와 점검 환경 수집 완료 시 발행). item 이벤트의 `ts` 는 발행 시각(로그 이벤트와 같은 기준,
  클라이언트의 이벤트 정렬·표시용)이며 상태 갱신 시각 `state.updated_at` 과 별개다. item 페이로드 = CheckItem 필드 + `group_title` +
  `state`(3절 ItemState, auto_summary·note_manual·history kind 포함) + `running`(플러그인 스레드 실행 중) + `queued`(실행 슬롯 대기;
  표시 "대기") + `device_wait`(기기 미연결로 기기 플러그인 보류) + `next_run`(초; 잠금 항목은 null) + `files[{check, path, url}]`.
  summary = `{counts{pending,running,pass,fail,review,na,error}, total, applicable, done, progress, fail_high, groups[{id,title,total,applicable,done,fail,review,counts}], running, queued, device}`
  (`running` 은 실제 실행 중 항목 수, `queued` 는 슬롯 대기 수). 플러그인의 `ctx.log` 줄은 `log.item` 에 항목 ID 를 싣는다.
- 실행 모델: 항목 상태 `running` 은 첫 플러그인이 실행 슬롯(세마포어 `max_parallel`)을 얻어 실제로 시작된 뒤에만 설정·발행하고,
  슬롯을 기다리는 동안은 직전 상태를 유지한 채 `queued` 로 구분한다. 한 항목 안의 스펙은 순차, 항목 간은 최대 max_parallel 스레드.
- 플러그인 시간 상한: `_run_check` 는 `asyncio.wait_for(asyncio.to_thread(fn), spec.timeout)` 로 실행하며 초과 시 `ctx.cancel_event` 를
  설정하고 경고 로그("[플러그인] 플러그인 시간 초과(Ns) → 실행 슬롯 해제, 작업 스레드는 협조 중단 요청 후 종료까지 백그라운드 실행")를
  남긴 뒤 `error` 결과 "플러그인 시간 초과(Ns) → 백엔드 응답·입력 크기 확인"(증적에 timeout 값과 조정 방법)로 대체한다. 슬롯은 즉시
  해제되고 스레드는 플러그인이 반환할 때까지 백그라운드에서 돈다. `engine.stop()` 도 실행 중 컨텍스트에 중단을 요청한다.
- 스케줄러: 1초 틱마다 잠금·실행 중·NA 항목을 건너뛰고 만기된 주기 스펙만 `run_item(checks=due, by="scheduler")` 로 실행한다.
  플러그인 `platforms` 가 대상 플랫폼을 포함하지 않는 스펙은 예약·실행하지 않는다(`_schedulable`; 타 플랫폼 스펙 공회전 방지).
  `interval` 은 실행 완료 시점부터의 최소 간격이다. `pending` 초기화 항목은 `_rerun` 집합을 통해 다음 틱에 전체 스펙을 `by="reset"` 으로
  다시 실행한다(3절).
- 기기 연결 감시(`engine.device_poll` > 0 이고 백엔드가 있을 때): `device_poll` 초마다 `backend.available()` 을 스레드에서 호출해
  `device{connected, detail(연결 시 백엔드 설명, 해제 시 사유), since}` 를 유지한다. 변화 시 로그("기기 연결됨"/"기기 연결 해제")와
  `device` 이벤트를 발행한다. 해제 중에는 `is_device_check` 스펙을 실행하지 않고 보류 목록(`_deferred`)에 넣으며, 실행한 스펙이 없는
  항목은 상태·결과·갱신 시각을 그대로 두고 비고에만 "기기 미연결 대기: <플러그인>" 를 표시한다(점검자 비고는 보존, `device_wait=true`).
  스케줄러도 해제 중에는 기기 스펙을 만기 상태로 남긴다. 재연결 시 대기 표시를 걷고 보류한 스펙을 `by="device"` 로 즉시 실행하며 점검
  환경을 다시 수집한다. 시작 시 자동 점검(`run_on_start`)은 첫 기기 상태 확인을 최대 15초 기다린 뒤 실행한다. `device_poll: 0` 또는
  백엔드 없음(정적 점검만)이면 항상 연결로 간주하고 detail 에 그 사실을 적는다. 시뮬레이션 백엔드는 항상 연결.
- 점검 환경(`snapshot["environment"]`): 시작·재연결 시 플랫폼별 `adb.device_info`/`ios.device_info` 를 항목과 무관하게(`__environment__`,
  기본 상한 120초) 1회 실행해 결과 `data` 의 JSON 직렬화 가능 값 + `{check, status, summary, evidence, backend, ts}` 를 기록하고
  로그 "점검 환경 기록: [플러그인] 요약" 과 `device` 이벤트(`environment` 포함)를 발행한다. 리포트의 "점검 환경" 절.
- 아티팩트(`snapshot["artifact"]`, `compute_artifact(target)`): 시작 시 apk(Android) / ipa 또는 app_dir(iOS) 의 `{path, name, kind,
  exists, sha256, size, mtime, version, version_code, version_source, package|bundle_id, collected_at, notes}` 를 계산한다. 버전은
  디코딩된 매니페스트의 versionName/versionCode 또는 Info.plist 의 CFBundleShortVersionString/CFBundleVersion 에서 읽고, 없으면
  `<evidence_dir>/artifact.json`(`xraygun pull` 생성)을 sha256 또는 경로가 일치할 때만 병합한다(min_sdk/target_sdk/debuggable/signer/
  splits/pull_collected_at 추가; 불일치는 notes). apk/ipa 가 없고 artifact.json 만 있으면 그 내용을 쓴다. 로그 "아티팩트 기록: <이름>
  sha256 <앞 12자> 버전 <v>" 를 남기고, 상태 파일에 저장된 이전 sha256 과 다르면 "아티팩트 변경 감지 … 전체 재점검 필요" 경고.
- 입력 변경 감시(`engine.watch_inputs`): target 의 manifest/apk/ipa(파일)·source_dir/app_dir(디렉터리) 를 `watchfiles`(설치 시,
  `watch_mode=watchfiles`) 또는 15초 mtime 폴링(`poll`)으로 감시하고(감시 대상 없음 → `none`), 변경 후 3초 디바운스(`INPUT_DEBOUNCE`)
  뒤 로그 "입력 변경 감지: <경로> → 정적 점검 재실행" 과 함께 잠금·NA 가 아닌 항목의 정적 스펙(interval 없고 기기 플러그인 아님)을
  `by="watch"` 로 실행한다. 실행 중인 항목은 완료 후 전체 재실행 대상(`_rerun`)에 넣는다. xraygun.yaml 자체는 재로드하지 않는다.
- 증적 파일: 플러그인 결과 `data["files"]`(3절) 를 항목 페이로드 `files` 로 노출하고, `resolve_evidence_path(evidence_dir, rel)` 가
  `evidence_dir` 아래의 실제 파일만 허용한다(경로 정규화 후 `..`·절대 경로·드라이브 문자·심볼릭 링크로 밖을 가리키는 요청과 없는
  파일은 None → 404).
- 영속화(state.json): `{saved_at, project, checklist, target, items{...}, plugin_state{item: {check: state}}, artifact{path, sha256,
  version}}`. `plugin_state` 는 `_ctx_state` 중 JSON 직렬화 가능한 값만(logcat 커서 `last_ts`, 누적 탐지 수, 집계 시작 시각 `since`,
  스크린샷 보관 목록, 사용자 탐지 결과 등; 객체·집합은 프로세스 안에서만 유지) 담고 시작 시 복원해 누적 집계를 이어 간다(복원 건수
  로그). 저장은 tmp 작성 후 교체이며 OSError(Windows 파일 잠금 등)는 0.2초 간격 3회 재시도 후 경고 로그로 남기고 예외를 전파하지
  않는다. 직렬화 불가 값은 문자열화(`default=str`). 해석 불가 파일은 `.bak` 보존 후 초기 상태, `running` 은 `pending` 으로 복원
  (강제 종료 뒤에만 남는다: 정상 종료로 중단된 점검은 실행 전 상태와 잠금을 저장하고, 실행 중 입력한 수동 판정과 초기화는 유지).
- 로그 level: info / ok / warn / fail / error. 항목 판정 로그 `<ID> <제목>: <상태> - <요약>` 의 요약은 160자, 실행 도중 수동 판정이
  입력된 항목의 `수동 판정 유지` 안내에 병기하는 자동 결과 요약은 120자에서 자르며 잘린 경우에만 끝에 `…`(U+2026) 를 붙인다
  (`xraygun/engine.py` 의 `_clip`; 상태의 `note`/`auto_summary` 는 자르지 않는다).
- REST: `GET /api/snapshot`, `GET /api/summary`, `GET /api/items`, `GET /api/items/{id}`(없는 항목 404), `GET /api/device`
  (`{device, environment, artifact, engine}`), `GET /evidence/{path}`(evidence_dir 기준 상대 경로의 파일, `Cache-Control: no-store`, 연 시점 크기의 사본;
  범위 밖·없는 파일은 404 "증적 파일 없음 (evidence_dir 아래의 기존 파일만 제공)"), `GET /api/checks`(name, description, platforms),
  `POST /api/items/{id}/status {status|null, note|null, by}`(잘못된 상태 값·`running` 지정 → 400),
  `POST /api/items/{id}/run?unlock=`(자동 점검 없는 수동 항목 → 400; 수동 판정 고정 항목은 `unlock=true` 없이는 409 와 안내 문구
  "수동 판정 고정 항목 → 잠금 유지 (자동 결과로 교체하려면 unlock=true 지정)", `unlock=true` 면 잠금 해제 후 실행; 응답 `{ok, item, unlock}`),
  `POST /api/run-all?include_locked=`(고정 항목 포함 여부, 기본 제외), `GET /api/report.md`,
  `WS /ws`(첫 메시지 snapshot, 이후 item/log/device; 클라이언트가 "snapshot" 전송 시 재전송). `POST .../status` 는 이력 kind 를
  상태 변경(manual)·같은 상태 확정(confirm)·비고만(note) 으로 기록한다.
- 서버 보안 경계(인증 없는 로컬 도구): 상태 변경 POST 와 `/ws` 는 Origin 헤더가 있으면 요청 Host 와 동일 출처이거나
  `create_app(allowed_origins=...)` 목록에 있어야 한다(불일치 403, WS 는 핸드셰이크 거부; `null`·비정상 Origin 거부). Origin 이 없는
  CLI·TUI 등 비브라우저 요청은 허용. 모든 HTTP 응답(index, /static, API)에 `Content-Security-Policy`(default-src 'self'; script-src 'self';
  style-src 'self'; img-src 'self' data:; connect-src 'self' ws: wss:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'),
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` 를 붙인다(`/evidence` 응답 포함; 대시보드는 인라인 스크립트·스타일 없이 동작).
  기본 바인드 127.0.0.1, 다른 주소에 바인드하면 네트워크 노출 경고를 엔진 로그에 남긴다.
- 클라이언트 인터페이스(`client.py`): `snapshot()`, `set_status(item_id, status|None, note|None, by)`, `run_item(id, unlock=False)`
  (고정 항목은 unlock 없이는 서버 409 / `InProcessClient` 는 같은 문구의 ServerError), `run_all(include_locked=False)`, `report()`,
  `evidence(path) -> bytes`(없거나 evidence_dir 밖이면 ServerError), `events()`(async iterator; 첫 원소 snapshot, 이후 item/log/device),
  `close()`, `description`.
- 리포트(`report.py`): Markdown 헤더에 기기 연결 상태 줄, "점검 환경" 절(device_info 요약·증적 40줄), "아티팩트" 절(경로·sha256·크기·
  버전·수정/수집 시각·서명자·minSdk/targetSdk/debuggable·참고) 을 싣고, 항목 절에 표준 링크(URL)·증적 120줄(초과분은 "(외 N줄, JSON
  리포트 참조)")·판정 확정(confirm)·비고(note) 이력 최근 10건을 적는다. JSON 리포트(`format` xraygun-report, `format_version` 3)는
  device/environment/artifact 와 이력 전체, `hooks`·`traffic`·항목별 `pinned` 를 담는다(13.16).
- 후킹·트래픽 서비스(13절): `Engine(..., hooks=None, traffic=None)` 으로 받은 서비스를 `start()` 에서 `run(bridge)` task 로 띄우고 `stop()` 에서 8초 상한으로
  멈춘다 (루프가 아직 한 번도 실행하지 않은 서비스 task 는 `run()` 진입 전에 취소하고 `stop()` 만 호출: 시작 직후 종료에서 늦게 시작한 `run()` 이 종료 요청을
  잃고 8초를 기다리지 않게). 서비스 쪽도 종료 요청을 되돌리지 않는다: `HookService.run()`·`FlowService.run()` 은 먼저 불린 `stop()` 을 유지해 준비 없이
  바로 반환하고(직접 호출 포함), 준비 중(카탈로그·lint·세션 정리·복원, 저장소 복원·근거 재계산·세션 준비) 불린 `stop()` 은 각 단계 뒤에 확인해
  루프·autostart 부착·자동 세션을 만들지 않고 반환한다. 서비스가 있으면 snapshot 에 `hooks`·`traffic`(각 서비스 `status()`, 없으면 null), `engine_info()` 에 같은 키의 요약(아래 스냅샷·로그 행), WS 에 `hook`·`hook_events`·`flows` 이벤트,
  로그에 `category`(`hook`/`flow`/`device`)가 붙는다. 서비스 요청은 `Engine.trigger_checks(item_id, names, by)`(by = `hook|hook-end|flow|flow-end`,
  `updated_by` 는 `auto(<by>)`), 기기 보류는 `Engine._deferred_now(name)`, 프로젝트 후킹 스크립트의 항목 연결은 `Engine._autobind_hooks()`, 수동 증적은
  `Engine.pin_evidence(...)`(REST `POST /api/items/{id}/pins`). REST 추가 경로(`/api/hooks*`, `/api/flows*`, 수집 가드, 증적 MIME 정책)와 클라이언트 메서드는
  13.14.

## 7. TUI (`xraygun/tui.py`, Textual)

- `class XraygunApp(App)`; 생성자 `XraygunApp(client, *, engine=None, server=None, dashboard_url=None)`.
  `engine` 이 주어지면 `on_mount` 에서 `await engine.start()`, `server`(uvicorn.Server) 가 주어지면 `server.serve()` 를 task 로 실행,
  종료 시 uvicorn `Server.should_exit = True`, `Engine.stop()`.
- 레이아웃: Header(프로젝트·대상·백엔드·서버 연결 상태·기기 연결 상태(`device` 이벤트 반영, 연결 해제 시 사유 표시)) / 좌: 요약(진행률 ProgressBar, 상태별 건수, 분류별 현황, 점검 환경·아티팩트 줄) /
  중앙: 검색 Input + DataTable(ID, 항목, 심각도, 방식, 상태, 최근 점검, 요약) / 우: 상세(표준 매핑 MASVS·MASWE·MASTG·Top10 제목,
  설명, 점검 절차, 자동 점검 목록·최근 결과·다음 실행 초, 증적, 증적 파일 경로(`files`), 비고, 이력(kind 표기), 잠금 여부) / 하단: RichLog(실시간 로그) / Footer(`XraygunFooter`: 160열 미만이면 compact, 140열 미만이면 키를 두 줄로 나눔; `FOOTER_COMPACT_WIDTH`·`FOOTER_TWO_ROW_WIDTH`).
  표의 상태 열은 `queued` 항목을 "대기", `device_wait` 항목을 "기기 대기" 로 구분해 표시한다.
- 키: `g` 양호, `v` 취약, `c` 확인필요, `n` 해당없음, `u` 미점검(초기화), `r` 재점검(수동 판정 고정 항목은 거부),
  `R`(Shift+r) 잠금 해제 재점검(Footer 에는 "r/R 재점검" 한 항목으로 표시), `a` 전체 자동점검, `f` 상태 필터 순환,
  `p` 플랫폼/그룹 필터 순환, `/` 검색 포커스, `e` 비고 입력, `s` 상세 패널 토글, `l` 로그 패널 토글, `q` 종료. Esc: 표로 복귀.
  `h`(`show=False`, `action_cycle_pane`): 하단 패널 순환 로그 → 후킹 → 트래픽(Footer 에 표시하지 않는 숨은 키, 알림 `하단 패널: {로그|후킹|트래픽}`).
- 후킹·트래픽(스냅샷 `hooks`·`traffic` 이 있을 때): 점검 환경 블록에 `hooks_line()`(`후킹 {state_ko} · pid {pid} · 스크립트 {n} · 이벤트 {m}`)과
  `traffic_line()`(`트래픽 {n}건 · 세션 {id|없음} · 평문 {c} · TLS 실패 {t} · CA {ca_trust_ko}`), 활성 캡처 세션이 없으면 경고 줄 `캡처 세션 없음 →
  xraygun flows session start`. 하단 패널의 후킹 줄은 `[hh:mm:ss] {script} {kind} {api}({args}) [{tags}] → {items}`, 트래픽 줄은 `[hh:mm:ss] {kind_ko}
  {METHOD} {host}{path} → {status} {tls} 귀속={level}`. 상세 패널의 증적 파일 다음에 `후킹 관찰 (N)`, `트래픽 (N)`, `수동 지정 증적 (N)`(지정은 CLI·대시보드
  동작). `hook` 이벤트의 상태 변화는 `후킹 세션 {state_ko}: {detail}` 알림, `hook_events`·`flows` 는 패널 버퍼에만 쌓인다.
- 상태 색: pass green, fail red, review yellow, pending dim, running cyan, na dim italic, error magenta. 이모지 금지.
- 테스트: `tests/test_tui.py` 에서 `InProcessClient(Engine(demo))` 로 `run_test()`; 행 로드, `v` 키 판정, 필터 동작 확인.

## 8. 웹 대시보드 (`xraygun/web/`)

- 파일: `index.html`, `app.js`, `style.css` (외부 의존 없음, 시스템 폰트). 서버가 `/` 와 `/static/*` 로 서빙.
- 구성: 상단 바(제품명 "x-raygun", 프로젝트명, 대상 플랫폼·패키지, 백엔드, 서버 연결 상태, 기기 연결 상태 배지(`device` 이벤트·snapshot.device), 아티팩트 버전·sha256 앞 12자, 서버 시각) /
  KPI 타일(진행률, 취약(상 건수 병기), 확인필요, 양호, 미점검·점검중, 해당없음) / 분류별 현황(그룹별 누적 가로 막대: 취약·확인필요·양호·미점검, 범례와 직접 라벨) /
  도구 모음(검색과 `증적 포함` 선택(증적 줄·플러그인별 요약·증적까지 검색), 그룹·상태·방식·심각도·플랫폼 필터, 전체 자동점검, 리포트 다운로드(.md), 스냅샷 JSON) /
  항목 표(정렬 가능; 행 클릭 → 상세) / 상세 패널(표준 매핑 링크: MASVS·MASWE·MASTG·Top10 제목, 입력 경로(`target` 의 source_dir/manifest/apk/ipa/app_dir), 설명, 점검 절차, 자동 점검 목록과 최근 결과·다음 실행(플러그인별 증적 줄·data 펼침),
  증적, 증적 파일(`files` 의 url 로 링크, PNG 는 인라인 이미지 `/evidence/<path>`), 비고 입력, 판정 버튼 양호/취약/확인필요/해당없음/초기화, 재점검, 잠금 표시, 이력(kind 표기)) / 하단 실시간 로그(레벨 필터와 `기기` 분류 필터(기기 감시·점검 환경 로그), 일시정지, 지우기, 접기; `item` 이 있는 줄은 항목 열기 — 플러그인의 `ctx.log` 줄 포함).
  항목 표의 상태 셀은 `queued` 를 "대기", `device_wait` 를 "기기 대기" 로 표시하고 KPI 의 점검중 건수는 summary.running(실제 실행 중)을 쓴다.
- 후킹·트래픽 화면 요소(서비스가 있을 때): 상단 바 칩 `#hook-state`(`후킹 {state_ko}`, 툴팁 pid·스크립트·이벤트 수)·`#traffic-state`(`트래픽 {n}건 · TLS 실패 {t}`, 활성 캡처 세션이 없으면 본문에 ` · 세션 없음`: `stats.active_session` 이 비었거나 `stats.warning`),
  하단 카드의 패널 탭 `#pane-tabs`(`role=tablist`/`role=tab`·`aria-selected`, `로그 · 후킹 · 트래픽`, `setPane(name)`, ArrowLeft/Right·Home/End 로 이동(roving tabindex), 선택은 `xraygun.pane` 으로 기억). `#hooks-body`: 상태 줄(상태, pid, 적용·오류 스크립트 수,
  frida 호스트·기기 버전, 우회 배지 `우회 {name}`), 스크립트 칩(필터), 이벤트 표 `시각 · 스크립트 · 종류 · API · 인자 · 태그 · 항목 · 횟수`(종류 `시작 · 증적 · 판정 ·
  판정(항목) · 로그 · 파일 · 진행`, 항목 버튼은 상세 열기), 버튼 `부착 · 분리 · 재시작 · 스크립트 적용… · 프로브 실행 · 일시정지 · 지우기`(재시작 확인 `관측 버퍼를 비우고
  새 세션 시작 → 계속 진행`, 프로브 확인 `프로브 스크립트는 런타임 보호가 있는 앱을 종료시킬 수 있음 → 관측 완료 후 실행`), `#hk-unload` 스크립트 해제 선택
  (`unloadableScripts()`: 적용된 사용자·프로브·우회 스크립트와 가장 나중에 로드된(`load_seq` 최대) 스크립트가 관측이면 그 하나, 서비스
  `_check_unload_allowed` 와 같은 규칙; 그 밖의 관측 스크립트는 세션 재시작으로 해제; `#hk-script` 는 `disabled` 스크립트 제외), 이벤트 링 버퍼 2000건.
  `#flows-body`: 캡처 세션 제어 `#fl-session-active`·`#fl-name`·`#fl-ca-trust`·`#fl-tls-floor`·`#fl-tweak`·`#fl-note`·`#fl-retag`·`#fl-session-start/update/stop`
  (`sessionFields('start')` 는 빈 이름을 `LADDER_STAGE_KO` 단계 라벨로, `update` 는 비어 있지 않은 이름·비고만, `재지정` 은 `retag: true`), 필터
  `#fl-host`·`#fl-kind`·`#fl-attr`·`#fl-session`(`unsessioned` = `세션 없음 (N)`)·`#fl-tag`, `#fl-count`, `#fl-hosts`(호스트 목록 토글), `#fl-pause`, 표 `#flows-table` `시각 · 종류 ·
  메서드 · 호스트 · 경로 · 상태 · TLS · 귀속 · 플래그`(실시간 500행, `더 보기` 는 `GET /api/flows?offset=` 200건 단위; 표 영역 폭 컨테이너 질의 `@container flows`:
  1000px 미만 호스트·플래그 열 축소, 800px 미만 메서드·TLS·플래그 열 숨김 + 경로 칸 앞 `.path-method` 메서드 표기, 520px 미만 귀속 열 숨김, 호스트 인벤토리는 최초·최근
  → 평문·민감 순으로 숨김; `@container flowpane` 720px 미만이면 상세를 표 아래로 배치;
  제어 줄은 `.btn-group`(묶음 안 줄바꿈 금지, `.btn-group-end` 는 줄 오른쪽 끝) 단위로만 줄바꿈하고 세션 값 입력·플로우 필터는
  `.fl-fields`(남는 폭 안에서 묶음 내부 줄바꿈) 안에 둠 → 1440x900 에서 항목 상세·플로우 상세를 함께 열어도 `#hk-*` 동작 줄, 세션 값 줄,
  필터 줄이 각각 한 줄 (`#hk-script`·`#hk-unload` 는 고정 폭 176px, `#fl-session`·`#fl-tag` 는 `.fl-filter` 폭 상한 168px + 선택 값 title);
  후킹 이벤트 표는 `@container hookrows` 800px 미만에서 태그·횟수 열 숨김,
  API 칸 title 은 이벤트 한 줄 요약), 상세 `#flow-detail`(본문 파일 경로 줄·동작 버튼 줄은 줄바꿈, `요청 · 응답 · TLS · 귀속 ·
  토큰(JWT) · 민감 패턴 · 세션·출처`, `전체 본문(마스킹) 불러오기` → `?body=full`, `플로우 JSON 복사`; `귀속` 절은 `수준`·`근거`(`attribution.methods` 원문) 다음에
  `attributionEvidenceRows(attr)` 가 근거 객체별 줄 `소켓 소유자 UID`·`WireGuard 앱별 터널`·`후킹 접속 조인`(`ATTRIBUTION_SOURCE_KO` = `flows/model.py` 같은 이름,
  값 `<관찰 사실> → <판단>`: 예 `uid 10123 (com.example.demoapp) · 로컬 … · 원격 … · ESTABLISHED → 대상 앱 연결`, 후킹 조인이 소켓 소유자·WireGuard 근거와 어긋나면
  `→ 연결 단위 근거와 불일치, 근거만 기록`)을 넣는다), 호스트 인벤토리 `#flows-hosts`(`호스트 · 분류 · 건수 · 복호화 ·
  핸드셰이크 실패 · 평문 · 민감 · 최초 · 최근`), 활성 캡처 세션 없음 배너 `#traffic-banner`(세션 제어 줄의 `#fl-session-start` 가 선택한 CA 신뢰·이름으로
  `POST /api/flows/session {action: start, …}`). 항목 상세에 `후킹 관찰`(`#hook-observations`, 연결 스크립트·항목 지목 이벤트 최근 20건), `트래픽`(`#flow-observations`, `flow.*` 결과의 `flow_ids`
  버튼), `수동 지정 증적`(`#pinned-evidence`, 열기·해제; `resolvePinnedFlows` 가 404 인 플로우 핀을 `증적 삭제됨 → 증적 파일 참조` 로 표시하고 열기 비활성). 플로우 상세와 후킹 이벤트 행의 `증적 지정…` 은 `#pin-dialog`(`#pin-item` 항목 선택, `#pin-note` 비고)로
  `POST /api/items/{id}/pins` 를 보내고 `증적 지정: {ref} → {item}` 을 알린다. 로그 필터에 `hook`(후킹)·`flow`(트래픽) 옵션(`logCategory(entry)` 가
  `entry.category` 우선). 빈 상태 문구 `후킹 서비스 비활성 (hooks.enabled: false)`, `후킹 이벤트 없음 → 앱 기능 수행 후 확인`, `플로우 없음 → 프록시 애드온
  연결(xraygun proxy addon-path) 또는 내보내기 파일 가져오기(xraygun flows import)`, `트래픽 분석 비활성 (traffic.enabled: false)`. CSP 는 그대로(인라인 처리기·
  스타일 없음, `el()` 만, `innerHTML` 없음). `window.xraygun` 에 `flows`, `hooks`, `hookEvents`, `setPane`, `pin`.
- WebSocket 자동 재접속(지수 백오프), 연결 끊김 표시. 다크/라이트 테마(`prefers-color-scheme` + 토글, `data-theme`).
- 시각 규칙: 상태 색은 상태 전용(양호/취약/확인필요/미점검/점검중/해당없음/오류)이며 아이콘 없이 텍스트 라벨과 함께 쓴다. 차트는 얇은 막대,
  범례 상시 표시, 색만으로 구분하지 않는다. 팔레트는 light/dark 두 표면 모두에서 본문·상태 색의 대비(WCAG AA 기준)를 확인한 값만 사용한다.
  이모지 금지.

## 9. CLI (`xraygun/cli.py`, argparse, 진입점 `xraygun`)

| 명령 | 동작 |
|---|---|
| `init [-o xraygun.yaml] [--name]` | 프로젝트 설정 템플릿 생성 |
| `serve [-p FILE \| --demo [android\|ios]] [--host] [--port] [--no-run-on-start]` | 엔진 + 대시보드 서버 (`--host` 의 IPv6 는 `::1`·`[::1]` 모두 허용, 접속 주소 `http://[::1]:PORT`) |
| `start (동일 옵션)` | 단일 프로세스: 엔진 + 대시보드 + TUI |
| `tui [--server URL]` | 실행 중인 서버에 TUI 접속 |
| `watch [--server URL] [--level] [--timeout SEC]` | 이벤트 스트림을 한 줄씩 출력(기록·CI 용) |
| `status [--server URL] [--group] [--status] [--wide] [--json]` | 현재 상태 표 |
| `set ITEM STATUS [--note] [--by]`, `note ITEM TEXT [--by]` | 수동 판정 / 비고 (빈 TEXT 는 점검자 비고 삭제) |
| `run [ITEM ...] [--all] [--include-locked]` | 자동 점검 실행. 수동 판정 고정 항목은 `--include-locked` 지정 시에만 잠금 해제 후 실행(항목 지정 시 `unlock=true`, `--all` 시 `include_locked=true`); 미지정 시 서버의 409 안내를 stderr 에 출력하고 종료 코드 1 |
| `report [-o FILE] [--format md\|json]` | 리포트 저장 |
| `items [-p FILE \| --demo \| --checklist NAME_OR_PATH] [--group] [--platform] [--json]` | 체크리스트 항목·표준 매핑 나열(오프라인) |
| `checks`, `checklists`, `standards ID...` | 플러그인 목록, 내장 체크리스트, 표준 ID 조회 |
| `pull [-p FILE \| --demo] [--list] [--out DIR] [--decompile] [--update] [--json]` | Android 전용. `--list`: 설치된 서드파티 패키지(`pm list packages -3 -f`, `target.extra.user` 반영)와 versionName 표를 출력해 `target.package` 선택을 돕는다. 추출: `pm path` 의 base.apk 와 split 전부를 `--out`(기본 `<프로젝트>/.xraygun/apk`) 에 내려받고 `<evidence_dir>/artifact.json`(5절 `build_artifact`: sha256·크기·버전·SDK·debuggable·서명자·split 목록·수집 시각) 을 저장해 요약을 출력한다. `--decompile`: base.apk 와 feature split(`split_config.*` 제외)을 각각 `<out>/decompiled/apktool_<이름>`·`jadx_<이름>` 으로 디컴파일하고 권장값 `apk`(base.apk, 이름으로 식별), `manifest`(base), `source_dir`(`<out>/decompiled`, base 와 feature split 소스를 함께 스캔), `extra.manifests`(feature split 매니페스트) 를 안내한다. `--update` 는 `-p FILE` 설정 파일의 target 에 이 값을 기록(`--demo` 불가). `--json` 은 `{package, user, paths, base, artifact, artifact_path, suggest, decompile}` |
| `doctor [-p FILE \| --demo] [--json]` | adb, libimobiledevice(idevice_id/ideviceinfo/ideviceinstaller/idevicesyslog/idevicescreenshot), apktool, jadx, apksigner(선택), androguard 설치 여부와 기기 연결 상태(연결됨 / 미연결 / 연결됨 (시뮬레이션)), 엔진 설정(max_parallel/device_poll/watch_inputs; `기기 모니터` 행) 을 점검하고, Android 프로젝트에서는 `기기 사용자` 행(`pm list users` 의 사용자 목록과 `target.extra.user` 대조; 형식 오류·목록에 없는 사용자는 조치 문구)을 추가한다. 미설치 조치 문구는 Linux/macOS 와 Windows 설치 방법을 함께 적고, iOS 도구 행에는 "iOS 기기 점검(idevice* 도구)은 macOS/Linux 또는 WSL2 환경에서 수행" 안내를 붙인다 |

후킹·트래픽 명령 (13절; 오프라인 명령은 `-p FILE | --demo [android|ios]`, 서버 명령은 `--server URL`, 목록 명령은 `--json`):

| 명령 | 동작 |
|---|---|
| `hooks init [-p FILE]` | `hooks/` + `README.md` + `example_observe.js.disabled` 생성(기존 파일 유지) |
| `hooks list [-p FILE \| --demo] [--builtin] [--json]` | 표 `이름 · 출처 · 모드 · 플랫폼 · 항목 · autorun · 검증`, 끝 줄 `후킹 스크립트 {n}개 (내장 {b}, 프로젝트 {p}, 비활성 {d})`; `--builtin` 은 내장 전체 |
| `hooks lint [-p FILE \| --demo] [FILE ...] [--builtin] [--json]` | 머리말·구문(`compile_script`)·Frida 17 호환 검사, `{name}: 정상` / `{name}:{line}: {수준}: {message}`, 오류가 있으면 종료 코드 1. 기본 대상은 프로젝트 `hooks/` 뿐(`--demo` 는 `custom_demo.js`)이며 내장 59개는 `--builtin` 으로 포함; 파일·`--builtin`·`--json` 없는 검사는 끝 줄 `내장 스크립트 {n}개는 검사 대상 아님 → 포함 검사: xraygun hooks lint --builtin`. 구문 검사용 드라이버(`frida.attach(0)`)는 검사 뒤 `close()` |
| `hooks new NAME [--platform android\|ios\|both] [--items ID,...] [--mode custom\|observe] [--template basic\|java-method\|objc-method\|native-export]` | 템플릿으로 `hooks/NAME.js` 생성 (`스크립트 생성: hooks/{name}.js → 머리말 items 와 훅 대상 수정 후 xraygun hooks lint`) |
| `hooks run [-p FILE \| --demo] [--script REF ...] [--duration SEC] [--mode attach\|spawn] [--json]` | 서버 없이 부착 → 관찰 → `스크립트 · 관찰 · 판정 메시지 · 파일` 표와 `증적: {evidence_dir}/hooks/{session}`. `hooks.builtin: auto` 면 체크리스트로 `auto_builtin_set` 을 계산(`내장 스크립트 자동 선택 {n}개 (체크리스트 hook.* 스펙 기준)`) |
| `hooks status \| attach [--mode] \| restart [--mode] \| detach \| import SESSION_ID [--server URL]` | 세션 상태 줄·스크립트 표, 세션 제어, 이전 세션 병합 |
| `hooks load NAME [--param K=V ...] [--yes] \| unload NAME \| probe [--yes]` | 스크립트 적용(이미 적용된 것은 재적용; technique 는 `우회 스크립트 적용 → 관련 항목(NETWORK-06, RESILIENCE-01/02/18, AUTH-04) 판정 보류`; `mode: probe` 스크립트는 `probe` 와 같은 확인 질의, `--yes` 로 생략, 비대화식 stdin 은 취소, 질의는 stderr)·해제(`manual_unloaded`: 명시적 load·restart 전까지 자동 재적용 없음)·프로브 즉시 적용(확인 질의) |
| `hooks events [--script] [--item] [--kind] [--since SEQ] [--limit N] [--follow] [--timeout SEC]` | `[hh:mm:ss] {script} {kind_ko} {api}({args}) [{tags}] → {items}`; `--follow` 는 WS `hook_events` |
| `hooks pin SEQ --item ID [--session ID] [--note] \| unpin SEQ --item ID [--session ID]` | 후킹 이벤트(`<세션>:<seq>`)를 항목의 수동 지정 증적으로 기록·해제 |
| `flows import FILE ... [-p FILE \| --demo \| --server URL] [--kind har\|burp_xml\|burp_log\|caido_json\|caido_csv\|mitm] [--responses FILE] [--session ID]` | `{file}: {imported}건 수락, 중복 {merged}, 거부 {invalid} ({kind_ko})`; 직접 모드는 프로젝트 저장소에 쓰고 서버 모드는 `POST /api/flows/import` |
| `flows list \| show ID [--body] \| stats \| hosts \| watch [--server URL]` | 플로우 표(`시각 · 종류 · 메서드 · 호스트 · 경로 · 상태 · TLS · 귀속 · 플래그 · 세션`), 상세, 통계, 호스트 인벤토리, WS `flows` 줄 출력 |
| `flows session start\|stop\|update\|resume ID\|status [--ca-trust auto\|system\|user\|none\|unknown] [--transport] [--tls-floor-lowered] [--tweak TEXT] [--name] [--note]` | 캡처 세션 제어. `start` 는 4단계 신뢰 사다리 안내를 출력하고 자동 시작 세션을 교체, `--ca-trust auto` 는 Android 프로젝트에서 `ca check` 로 해석(`-p/--demo` 필요, iOS 거부) |
| `flows mark consent\|phase [--label] [--at ISO]`, `flows pin FLOW_ID --item ID [--note] \| unpin FLOW_ID --item ID` | 세션 마커, 플로우 수동 지정 증적 |
| `proxy status \| set [HOST:PORT] [--usb [PORT]] \| clear \| probe [--host H --port P] \| restore \| addon-path [--phase capture\|tls-floor] [--listen-host HOST] \| guide [--ios] [--tool]` | Android 기기 프록시 제어·확인(adb), mitmdump 명령줄, 전송·CA·신뢰 사다리 안내. iOS 의 `set/clear/probe/restore` 는 `iOS 는 CLI 설정 미지원 → xraygun proxy guide --ios 로 수동 절차 확인` |
| `ca hash FILE \| check [--file] [--ssh [USER@]HOST[:PORT] [--ssh-key PATH] [--ssh-user USER] \| --db FILE] [--yes] \| push [--file] \| install [--file] --dry-run \| install [--file] --confirm TOKEN \| uninstall` | CA 식별(`subject_hash_old`, SHA-256), 기기 저장소별 신뢰 확인(iOS 는 `--ssh`(탈옥 기기) 또는 `--db`(백업·덤프 로컬 사본)로 TrustStore.sqlite3 판정 후 확인 질의 또는 `--yes` 로 세션 `ca_trust` 기록), 사용자 저장소 설치 파일 push, 시스템 저장소 tmpfs 주입 게이트(13.15), 해제 |

`doctor` 는 후킹·트래픽 행(`P12_DOCTOR_ROWS`: `frida`, `브리지 번들`, `frida-server (기기)`, `후킹 스크립트`, `mitmdump`, `프록시 리스너`, `기기 프록시`, `프록시 CA 신뢰`,
`iOS 프록시·CA 안내`, `트래픽 수신`)을 같은 표에 더한다. 프로젝트 플랫폼 행은 `cfg.target.platform`(프로젝트가 없으면 `android`)으로 표시되므로 Android 행의
조치 문구는 모두 `Windows:` 절을 갖고 `!` 를 쓰지 않는다. `doctor --json` 의 `project.hooks`·`project.traffic` 은 비밀값을 가린 `to_dict()` 다. `serve`/`start`
의 시작 출력에는 `후킹 서비스: {state_ko} ({description})`·`트래픽 분석: 수신 대기 (POST /api/flows, 토큰 {설정|미설정}, 세션 {n}, 감시 {dir|없음})` 와 설정
경고(`설정 경고: …`)가 붙고, `format_event` 는 `hook`·`hook_events`·`flows` 이벤트와 로그 분류 접두(`[hook]`, `[flow]`, `[device]`)를 한 줄로 바꾼다.

출력은 `rich` 표. 오류는 stderr, 종료 코드 1. 경로·URL·명령이 든 출력 줄(`IO.say(..., soft_wrap=True)`: `init`, `hooks init/new/list/lint`, `pull`,
`report -o`, `flows import`, `flows show` 요청 줄, `hooks run` 증적 줄, `serve`/`start` 시작 줄, `proxy addon-path`)과 stderr 진단(`IO.error`/`warn`/`note`)은
콘솔 폭에서 줄바꿈 문자를 넣지 않는다(복사한 경로·명령 보존, 긴 `TMPDIR`·설치 경로 뒤 문구 유지). 그 밖의 문장 줄은 콘솔 폭(비 TTY 는 `COLUMNS` 또는
160열)에서 단어 단위 줄바꿈. `--server` 기본값 `http://127.0.0.1:8765`. `main()` 은 시작 시 `_ensure_utf8_streams()` 로
stdout/stderr 가 UTF-8 이 아니면(Windows cp949 콘솔·파이프) `reconfigure(encoding="utf-8", errors="replace")` 한다(재설정 불가 스트림은 유지).
`serve`/`start` 는 서버 기동 전 `_check_bind` 로 같은 주소에 바인드해 "포트 사용 중"·권한 없음·바인드 불가 주소를 CliError 로 안내한다.
기동 후에는 `state_file` 디렉터리(`state_file: null` 이면 증적 디렉터리의 상위)에 서버 표식 `.server.json`(pid·url·evidence_dir)을 쓰고(같은 증적 디렉터리에 응답하는 서버가 있으면 기동 전 `실행 중인 서버 감지 ({url}, 같은 증적 디렉터리) → …` 로 거부, `--demo` 예외),
종료 시 자기 pid 의 표식만 지운다. SIGTERM 은 `_sigterm_as_exit` 가 `SystemExit(143)` 으로 바꿔 uvicorn 의 신호 재전달 뒤에도 이 정리 경로를 거치며,
`start` 에서는 내장 서버 작업(`tui._serve_guard`)이 이 종료를 받아 TUI 를 닫는다(터미널 복원, 종료 코드 143).

## 10. 데모 픽스처와 테스트

- `xraygun/demo/android/`: `AndroidManifest.xml`(debuggable, allowBackup, cleartext, exported 컴포넌트, 딥링크, 위험 권한, FileProvider, NSC 참조),
  `res/xml/network_security_config.xml`, `res/xml/file_paths.xml`, `src/com/example/demoapp/*.java`(취약 패턴과 일부 보호 구현 흔적).
- `xraygun/demo/ios/`: `DemoApp.app/Info.plist`(ATS 예외, URL 스킴, 사용 설명 키), `DemoApp.app/DemoApp`(생성 스크립트로 만든 최소 Mach-O; 문자열 포함),
  `DemoApp.app/embedded.mobileprovision`(XML plist 구간 포함), `DemoApp.app/PrivacyInfo.xcprivacy`, `src/*.swift`.
- 테스트는 기기·네트워크 없이 `DemoAdb`/`DemoIos`/`FakeAdb`/`StubIos`/가짜 idevice*·apktool·jadx 셸 스크립트/임시 디렉터리로 실행한다.
  실기기 결함을 고친 동작(exec-out 인용·읽기 실패 문구, WAL, 다중 사용자, 클립보드 길이 치환, 네트워크별 프록시, DevTools 소켓,
  libimobiledevice 1.3.0 상태 줄·`<private>`·ideviceinstaller 1.2 구문·iOS 17 스크린샷, 앱 확장, 시간 초과·기기 해제·입력 변경·
  plugin_state 복원)은 시뮬레이션 백엔드가 그 형식을 재현해 회귀 테스트로 고정한다. 체크리스트 회귀는 `tests/test_checklist_patterns.py`
  (조각 A, 검증기·로더 규칙, 병합·문서 최신 여부)와 `tests/test_checklist_b_patterns.py`(조각 B, 항목별 howto·스펙 바인딩). 서버 테스트는
  8765 외의 포트를 쓴다.
- 후킹·트래픽 시뮬레이션: `DemoFridaDriver(platform, seed, clock)`(순수 Python `FridaDriver`; 기기 `Demo Pixel 7 (rooted)`·`Demo iPhone 12 (jailbroken)`, 앱
  `com.example.demoapp` pid 4242, `create_script` 는 따옴표를 인식하는 괄호 균형 검사, `load()` 뒤 `xraygun/demo/hooks/<platform>/<script>.jsonl` 의 줄
  `{"t": 초, "message": {...}, "data": null}`(또는 `{"t", "detach", "crash"}`)을 재생하고 20초 주기로 반복)와 `DemoFrida`(같은 `HookService` + 데모 드라이버,
  데모 사용자 스크립트 `xraygun/demo/hooks/custom_demo.js`(`items: STORAGE-01`, `mode: custom`)를 `scripts_dir` 로 복사; 내장 시뮬레이션 프로젝트(`--demo`)는
  오프라인 `hooks list`·`hooks lint`·`doctor` 도 같은 복사(`cli._seed_demo_scripts`)를 먼저 하므로 `serve --demo` 실행 여부와 무관하게 같은 목록, 사용자
  프로젝트의 `hooks/` 에는 조회 명령이 파일을 만들지 않음).
  `DemoTraffic(FlowService)` 는 처음 시작할 때(저장소에 `cap-demo` 가 없을 때) 점검자 세션
  `cap-demo`(`ca_trust: system`, `tls_floor_lowered: true`)를 열고 `xraygun/demo/traffic/<platform>.har` 를 현재 − 10분 시각으로 옮겨 가져온 뒤
  `<platform>_events.jsonl` 의 `xraygun.flow/1` 이벤트(피닝 도메인 TLS 실패, TLSv1.3/TLSv1.0 협상, 비TLS TCP)를 재생하고, 이후 20초마다 피드 요청 1건과 다음
  이벤트 1건을 더한다. 다시 시작하면 `FlowService` 와 같이 `reload()`·`prune_bodies()` 로 기록을 복원하고(회전 없음, 점검자 세션은 `server-stop` 으로 닫혀
  보존, 마커·가져오기 기록 유지) `cap-demo` 를 재개하며 초기 HAR·이벤트 재생을 생략하고 피드 번호를 복원한 마지막 `/v1/feed?page=N` 다음부터 잇는다
  (`restored_ticks()`, 로그 `DEMO_RESTORE_LOG` = `시뮬레이션 기록 복원: 플로우 {flows}건, 캡처 세션 {sessions}개 → cap-demo 재개, 초기 HAR·이벤트 재생 생략
  (피드 재생 {ticks}회 이후부터 계속)`). 데모 후킹 픽스처는 20초 에포크마다 새 `ts` 로 반복되고 `hook_detection_probe_*` 는 적용 3초 뒤 크래시 요약과 함께
  `process-terminated` 분리를 내어 재부착 경로를 재현한다. `DemoAdb` 는 프록시·CA 도우미 명령(`settings get/put/delete global
  http_proxy*`, `adb reverse`, `getprop ro.build.version.sdk`, `date +%s`, CA 저장소 `ls`, `pidof zygote64`, `nsenter`, `nc` 프로브, `/proc/net/tcp`·`tcp6`(`proc_net_root_only=True` 면 루트 셸에서만), `pm list packages -U [--user N]`,
  `dumpsys package` 의 `appId=`)에 응답한다.
- 테스트 대역: `tests/fakes/__init__.py`(`FakeHooksService`, `FakeFlowService`, `FakeClock`, `make_flow`, `make_session`, `make_hook_event`), `tests/fakes/hooks_fakes.py`
  (`FakeFridaDriver(steps)`, `FakeEngineBridge`, 가상 시계 `VirtualTime`), `tests/fakes/flows_fakes.py`(`FakeAddonClient`), `tests/fakes/deviceproxy_fakes.py`(`FakeAdbProxy`).
  픽스처 `tests/fixtures/hooks/*.js`(lint), `tests/fixtures/flows/*`(HAR 변형, Burp 저장 항목 XML·로그, Caido, `.mitm`, 애드온 이벤트), `tests/fixtures/certs/*`.
- 후킹·트래픽 시험 모듈: `tests/test_hooks_{scripts,protocol,service,real_frida,demo}.py`, `tests/test_hook_checks.py`, `tests/test_builtin_scripts_{android,ios}.py`,
  `tests/test_flows_{parsers,store,service}.py`, `tests/test_flow_checks.py`, `tests/test_deviceproxy.py`, `tests/test_deviceproxy_ios.py`, `tests/test_proxy_addon.py`,
  `tests/test_contrib_caido.py`(Caido 전달 플러그인·charset Python 코덱 동일성), `tests/test_contrib_burp.py`(Burp 전송 확장: 골든 사례 수집 계약·애드온 동일성·
  Java 상수 동기화·표현 규칙, gradle·java 가 있으면 빌드·JUnit·실제 xraygun 수집 서버 전송·jar 연결 시험·HttpClient 전송 형태),
  `tests/test_contrib_pycodecs.py`(두 전송 확장 공용 charset 자료의 최신 여부·사본 동일성·Python 코덱 일치), `tests/test_p12_{api,cli,ui}.py`,
  `tests/test_p13_attribution_ui.py`(플로우 상세 귀속 근거별 줄 `attributionEvidenceRows`: `ATTRIBUTION_SOURCE_KO` 동기화, node 실행),
  `tests/test_packaging.py`(`importlib.resources` 로 내장 스크립트 59개·브리지 번들·템플릿·데모 데이터 포함 확인, contrib 소스의 패키지 제외).
  포트: 8911–8913 헤드리스 대시보드(Chromium), 8914–8916 CLI·서버 하위 프로세스, 8917–8919 mitmdump·애드온, 8923 Caido 전달 플러그인 수신기·서버(사용 중이면 임의 포트),
  8927–8929 Burp 전송 확장 시험. 환경 변수 `XRAYGUN_SKIP_REAL_FRIDA`(로컬 프로세스 주입
  시험 생략), `XRAYGUN_MITM_PYTHON`(mitmproxy 가 설치된 별도 Python, 없으면 애드온 자체 시험·mitmdump 재생 시험 skip). `frida`·`mitmproxy`·`mitmdump`·Chrome·`node` 가
  필요한 시험은 없으면 사유와 함께 skip 하고 실패하지 않는다. `gradle`·`java` 가 없거나 Maven Central 의존성을 해석할 수 없으면(오프라인 캐시 없음) Burp 빌드 시험은
  사유와 함께 skip. 시험은 주입 시계·가짜 대역으로 50 ms 를 넘는 sleep 없이 돈다. 전체 `pytest -q`(3,607개)는
  검증 환경에서 약 5분(P14 최종 측정: 3,390개 통과·2개 skip(프로젝트 venv 의 mitmproxy 부재, AF_INET6 미지원 환경의 실제 `[::1]` 바인드 시험), 285.7초,
  `XRAYGUN_MITM_PYTHON` 지정, 실 Frida 주입·헤드리스 Chromium·mitmdump 재생·Burp 전송 확장 Gradle 빌드와 JUnit·Caido 전달 플러그인 node 시험 포함).
  지원 하한 Python 3.10.20(약 100자 `TMPDIR`)은 3,383개 통과·9개 skip(305.9초), 3.11.18(126자 `TMPDIR`)은 3,383개 통과·9개 skip(293.6초), 두 버전 모두
  실패 0건. 추가 skip 7개는 코덱 별칭 자료를 Python 3.13 기준으로만 비교하는 전달 플러그인 시험의 버전 조건, 공통 skip 2개는 3.13 과 같은 사유.
  P13 까지의 3.10 실패와 처리: (1) 전달 플러그인 대응 시험
  `tests/test_contrib_caido.py::test_bracketed_hosts_and_ignorecase_letters_mask_like_python`·
  `tests/test_contrib_burp.py::test_java_utf8_percent_decoding_and_bracketed_hosts_follow_python` 의 `http://[V1.x]/?token=…` 한 경우: 대문자 `V`
  IPvFuture 호스트를 Python 3.13.18 의 `urllib.parse.urlsplit` 은 허용(`[vV]`)하고 3.10.20·3.11.18 은 거부(`v` 만) → 실행 Python 의 애드온 결과를
  기준값으로 삼던 비교가 버전마다 다른 기준값. 기준값 계산을 `tests/test_contrib_pycodecs.py` 의 `forwarder_urlsplit_rule()`(`urllib.parse._check_bracketed_host`
  를 3.13.18 규칙으로 바꾸고 앞뒤로 `urllib.parse.clear_cache()`)로 감싸 모든 지원 버전에서 3.13 기준값, 3.13 에서 원래 규칙과 같음은
  `test_forwarder_urlsplit_rule_is_the_cpython_313_rule_on_every_python` 이 확인 (전달 플러그인 동작은 변경 없음). (2) 대량 마스킹 중 이벤트 루프 지연
  상한(50 ms) 시험 `tests/test_flows_service.py::test_masking_runs_in_worker_thread_and_loop_stays_responsive`: P13 3.10.20 전체 실행 3회 측정 86–101 ms,
  GC 계측 결과 측정 구간 안에서 워커 스레드의 전체(2세대) 순환 GC 1회가 89.9 ms 동안 GIL 을 점유 → 서비스 처리 지연이 아닌 GC 발생 시점에 좌우되던
  실패 (3.10 단독 측정 최대 지연 15–23 ms). 측정 직전 `gc.collect()`·`gc.freeze()`(종료 시 `gc.unfreeze()`)로 GC 를 측정 구간 밖으로 이동.
  (3) P14 첫 3.10.20 실행에서 드러난 `TMPDIR` 길이 의존 실패 `tests/test_cli.py::test_pull_decompiles_feature_splits_and_merges_extra_manifests`(같은
  `TMPDIR` 이면 3.13 에서도 재현): `xraygun pull` 추출 파일 표가 절대 경로를 표 열 폭에서 접어 파일 이름이 두 줄로 갈라지던 출력 결함 → 파일 열을
  추출 디렉터리 기준 이름으로 바꿔 해소 (`tests/test_cli.py::test_pull_table_names_files_relative_to_the_output_directory`).

## 11. 완료 기준

- 각 워크스트림: 코드 import 가능, 관련 pytest 통과, 문자열 표현 규칙 준수, 본 사양과의 불일치가 있으면 사양을 수정하지 말고 보고.
- 체크리스트: 조각 검증 통과(`--part`), 병합 후 전체 검증 통과(MASWE 78개·MASVS 24개·플랫폼 상세 코드 28개 전부 커버),
  `python scripts/export_checklist.py --check` 통과(docs/CHECKLIST.md 최신).
- 후킹·트래픽: `xraygun serve --demo android|ios` 에서 후킹 상태가 `부착됨`, 트래픽 플로우가 0건보다 많고 `hook.*`·`flow.*` 행이 `미점검` 을 벗어나 취약 판정을
  각각 1건 이상 낸다. `xraygun hooks lint --builtin` 이 내장 스크립트 전부를 오류 없이 통과하고(frida 가 있으면 `compile_script` 포함), 실 Frida 주입 시험
  (`tests/test_hooks_real_frida.py`)은 로컬 주입이 가능한 환경에서 통과한다. `mitmdump -nr tests/fixtures/flows/sample.mitm -s xraygun/proxy_addon.py --set
  xraygun_url=…` 재생이 실행 중인 서버로 수집된다. 내장 스크립트·템플릿·docs/HOOKS.md 는 표현 규칙 검사(`tests/test_core_tone.py`)를 통과한다.

## 12. Windows 네이티브 실행

- 지원 범위: Android 점검(adb.exe, apktool.bat, jadx.bat 은 `shutil.which` 의 PATHEXT 처리로 인식)과 iOS 정적 점검(IPA/.app 해석은 순수
  Python). iOS 기기 점검(idevice* 도구)은 libimobiledevice 공식 Windows 배포본이 없어 네이티브로는 미지원이며 `doctor` 가 WSL2(Ubuntu 에
  apt 설치 + usbipd-win 으로 USB 전달) 또는 macOS/Linux 를 안내한다. 코드에 OS 게이트는 없고 PATH 에 서드파티 빌드가 있으면 시도만 한다.
- 포트 사전 검사(`cli._check_bind`): Windows 의 `SO_REUSEADDR` 는 다른 프로세스가 듣는 포트에도 바인드를 허용하므로 `sys.platform == "win32"`
  에서는 `SO_EXCLUSIVEADDRUSE` 를 쓴다(그 외 플랫폼은 SO_REUSEADDR 로 TIME_WAIT 소켓을 사용 중으로 보지 않음; IPv6 는 V6ONLY). 검사·`make_uvicorn_server`
  모두 IPv6 대괄호를 떼고(`config.bind_host`) 바인드하며, 오류 문구의 주소는 `[::1]:8765` 표기.
- 인코딩: 콘솔·파이프 출력은 `_ensure_utf8_streams()` 가 UTF-8 로 재설정(9절), adb/idevice 서브프로세스 출력은 로케일과 무관하게 UTF-8 로
  디코딩(5절), 파일 입출력은 전부 `encoding="utf-8"`. `PYTHONUTF8=1` 없이도 한글 로그·prefs 증적과 한글 민감 패턴이 유지된다.
- 상태 파일: 편집기·백신의 파일 잠금으로 `tmp.replace` 가 실패하면 엔진이 3회 재시도 후 경고 로그로 남기고 계속 동작한다(6절).
- 시뮬레이션: `--demo` 는 동작하나 `sh` 가 없으면 DemoAdb 의 기기 셸 스크립트 구문 검사가 생략된다.
- TUI 는 Windows Terminal 등 VT 지원 콘솔에서 실행한다(PowerShell ISE·리다이렉션 환경 비대상).
- 후킹: `pip install 'xraygun[hooks]'` 는 Windows x64 CPython 용 frida 휠을 설치한다(3.13 win_amd64 실기기 검증은 미완). frida-core 는 Android 를 `adb.exe` 의
  adb 서버로, iOS 를 Apple Mobile Device Support(iTunes 또는 Apple Devices 앱의 usbmuxd 서비스)로 접속하므로 iOS 후킹에는 libimobiledevice 가 필요 없다.
  `hook.*` 행은 후킹 서비스가 도달 가능하면 실행되고 `ios.*` 동적 행만 `기기 미연결 대기` 로 남는다(13.1). `frida.attach(0)` 이 불가한 호스트에서 lint 는
  `구문 검사 생략 (frida.attach(0) 불가: …) → 정규식 검사만 수행` 으로 계속한다.
- 트래픽: `mitmdump.exe`(mitmproxy.org 설치 프로그램 또는 pipx)를 PATH 에 두고 `xraygun proxy addon-path` 의 명령을 쓴다. mitmproxy CA 기본 경로는
  `%USERPROFILE%\.mitmproxy\mitmproxy-ca-cert.pem`. `ca install` 주입 스크립트는 기기 셸에서만 돌므로 호스트 openssl·nc 가 필요 없다. 증적 참조 경로
  (`hooks/<세션>/…`, `flows/flows.jsonl`)는 `PurePosixPath`/`as_posix()` 로 POSIX 구분자를 쓴다. `doctor` 의 Android 행(프로젝트 플랫폼 행 포함) 조치 문구에는 모두
  `Windows:` 절이 있다(`tests/test_cli.py`, `tests/test_p12_cli.py`).

## 13. 후킹·트래픽 서비스 (Frida 런타임 계측 `hook.*`, 프록시 트래픽 `flow.*`)

두 서비스는 엔진 프로세스 안에서 `EngineBridge` 로 엔진과 연결되는 선택 구성 요소다. `hooks.enabled`·`traffic.enabled` 가 false 이거나
패키지를 가져올 수 없으면 서비스 객체가 없고(`Engine(hooks=None, traffic=None)`), `snapshot()["hooks"]`·`["traffic"]` 은 null,
`/api/hooks*`·`/api/flows*` 는 404, `hook.*`·`flow.*` 플러그인은 skip 을 돌려준다. `xraygun.hooks`·`xraygun.flows` 는 모듈 수준에서 `frida`·
`frida_tools`·`mitmproxy` 와 `xraygun.engine` 을 import 하지 않는다(`RealFridaDriver` 가 `run()` 시점에 `frida.aio` 를, `parsers.iter_mitm` 이 호출
시점에 `mitmproxy.io` 를 가져옴). `checks/hook.py`·`checks/flow.py` 는 `ctx.hooks`·`ctx.traffic` 을 덕 타이핑으로 읽고 선택 의존성을 import
하지 않으므로 레지스트리에서 빠지지 않는다. 후킹 스크립트 작성 규약(머리말, `xr.*`, 메시지 예시, 템플릿, 내장 카탈로그)은
[docs/HOOKS.md](HOOKS.md), 운용 절차는 README 3·5.13–5.16·6절.

### 13.1 엔진 연결 (`EngineBridge`, 트리거, 기기 보류, 자동 연결, 수동 증적)

| 구분 | 계약 |
|---|---|
| 팩토리 | `make_hooks(target, config, *, evidence_dir, project_dir, markers=None) -> HookService \| None`(`target.device == "demo"` 면 `DemoFrida`, 데모 `custom_demo.js` 를 `scripts_dir` 로 복사; `markers` 는 `traffic.pii_markers`), `make_traffic(target, config, *, evidence_dir, project_dir) -> FlowService \| None`(`demo` 면 `DemoTraffic`). 둘 다 `enabled: false` 면 None. CLI `_build_engine` 이 만들고 `checks/__init__.py` 의 가져오기 실패는 None 으로 처리 |
| 서비스 프로토콜 (엔진이 호출) | `enabled`, `description`, `async run(bridge)`, `async stop()`, `async on_device(connected)`, `reset_item(item_id)`, `status()`; 후킹 서비스는 `reachable()`, `on_scripts_changed(paths)`, `scripts()`, 트래픽 서비스는 `end_active_session(reason)` 을 추가로 제공 |
| 수명 | `Engine.start()` 는 `_autobind_hooks()` 를 `_seed_schedule()` 전에 실행하고 기기 감시 뒤 `hooks.run(bridge)`·`traffic.run(bridge)` 를 task 로 띄운다. `Engine.stop()` 은 아직 실행되지 않은 서비스 task(코루틴 `CORO_CREATED`)를 먼저 취소하고, 서비스마다 `asyncio.wait_for(service.stop(), 8)`(`SERVICE_STOP_TIMEOUT`, 초과 시 `{후킹\|트래픽} 서비스 종료 시간 초과 → 강제 진행`) 뒤 task 를 취소한다. 서비스의 `stop()` 은 `run()` 전에 불려도 유지된다 (`run()` 이 준비·부착·자동 세션 없이 반환, 준비 단계마다 종료 요청 확인). 트래픽 서비스는 종료 시 활성 캡처 세션을 `ended_reason: server-stop` 으로 닫는다. 기기 연결 변화는 `await service.on_device(connected)` 로 전달 |
| `EngineBridge` | `loop`, `target`, `evidence_dir`, `state_path`, `platform`, `items`(id → `CheckItem`), `states`(읽기 전용 보기), `device_connected`, `async log(msg, level="info", item_id=None, category=None)`, `async publish(event)`, `trigger_checks(item_id, names, by)`, `hooks_reachable_changed(reachable)`, `is_locked(item_id)`, `item_status(item_id)`, `run_in_thread(fn, *args)`, `hook_specs()`, `flow_specs()`(항목 id → 해당 접두 스펙 목록), `active_bypass()`(후킹 상태의 `bypass_active`), `ca_trust()`(활성 캡처 세션의 신뢰 단계, 없으면 `unknown`), `hook_session_id()`, `hook_skew_ms()` |
| `Engine.trigger_checks(item_id, names, by="hook")` | 루프 스레드 전용 동기 호출. `names ∩ 항목의 스펙 이름` 만 실행하며 비면 무시, 잠금·해당없음 항목은 무시, 실행 중인 항목은 `_pending_triggers[item_id]` 에 합쳐 두었다가 `run_item` 종료 시 이어서 실행한다. `by` 는 `hook`, `hook-end`, `flow`, `flow-end` 이며 `updated_by` 와 이력의 판정자는 `auto(<by>)` |
| 기기 보류 (`Engine._deferred_now(name)`) | `is_device_check(name)` 이 아니면 보류하지 않는다. `hook.*` 는 `device_connected` 또는 `hooks.reachable()` 중 하나라도 참이면 실행, 나머지 기기 플러그인은 `device_connected` 기준. `run_item` 보류·스케줄러 필터·기기 해제 비고(`기기 미연결 대기: …`) 세 지점이 이 함수를 쓴다. 후킹 서비스는 도달성이 바뀔 때마다 `bridge.hooks_reachable_changed(reachable)` 를 호출하고 엔진은 true 면 보류된 `hook.*` 스펙을 즉시 실행·대기 비고를 걷으며, false 이고 기기도 미연결이면 비고를 다시 쓴다 |
| 입력 감시 | `_watch_targets` 에 `hooks.scripts_dir` 가 추가되고 `_input_debounce` 는 그 아래 경로를 정적 재점검 대신 `hooks.on_scripts_changed(paths)` 로 넘긴다 (재스캔·lint·`stale` 표시, 13.4) |
| 자동 연결 (`Engine._autobind_hooks`) | `hooks.autobind` 가 켜져 있으면 `service.scripts()` 의 항목 중 `origin == "project"` 이고 `mode` 가 `observe`·`custom` 인 스크립트의 머리말 `items` 마다: 알 수 없는 ID 는 `알 수 없는 항목 ID: {id} ({script}) → 머리말 items 확인` 1회, 해당없음 항목은 건너뜀, 항목에 `hook.observe` 스펙이 있으면 `scripts` 목록에 이름을 추가(`사용자 스크립트 자동 연결: {script} → {item} (hook.observe, 기존 스펙에 추가)`), 없으면 `CheckSpec("hook.observe", params={"scripts": [이름], "absent_status": "review"}, interval=30, timeout=30)` 를 `item.checks` 에 덧붙이고 `method: manual` 항목은 `hybrid` 로 승격(`사용자 스크립트 자동 연결: {script} → {item} (hook.observe)`). 메모리에서만 바뀌고 체크리스트 파일·`xraygun items` 출력은 그대로다. probe·technique 스크립트와 내장 스크립트는 대상이 아니다 |
| 수동 지정 증적 (`Engine.pin_evidence(item_id, kind, ref, note, action)`) | `kind` ∈ `flow`(플로우 id `f-…`) \| `hook`(`<후킹 세션>:<seq>`), `action` ∈ `pin` \| `unpin`. 지정 시점의 서비스 데이터로 마스킹된 한 줄 라벨을 만들어 `ItemState.pinned` 에 `{kind, ref, label, note, ts, by: "manual"}` 로 저장(항목당 50건 `PINNED_LIMIT`, 같은 참조 재지정은 비고·시각만 갱신)하고 상태 파일을 저장한 뒤 `item` 이벤트를 발행한다. 서비스가 모르는 참조와 지정되지 않은 참조의 해제는 `KeyError("알 수 없는 증적 참조: …")`(REST 404), 상한 초과는 `ValueError("지정 증적 상한 초과 (50건)")`(REST 400). 집계·`pending` 초기화는 `pinned` 를 지우지 않는다 |
| 스냅샷·로그 | `snapshot()` 에 `hooks`(후킹 `status()` 전체), `traffic`(트래픽 `status()` 전체) 키. `engine_info()`(`GET /api/device` 의 `engine`, 스냅샷의 `engine`)의 `hooks`·`traffic` 은 요약만 담는다: 후킹 `{enabled, state, state_ko, pid, scripts(로드된 스크립트 수), events(스크립트별 관측 수 합), device_reachable}`, 트래픽 `{enabled, flows, sessions(세션 수), active_session{id, name, started, auto, ca_trust}, tls_failed, cleartext}`(서비스 없으면 null). 스크립트 목록·머리말 `params`(`pii_markers` 등)·1차 도메인 목록은 요약에서 제외. 로그 항목에 `category`(`hook`, `flow`, `device`, 없으면 null). 엔진의 `log/_record/_log_soon/_thread_log` 가 `category` 인자를 받으며 서비스 로그는 서비스별 분류로 기록된다 |
| 시작 경고 | `load_project` 가 모은 `ProjectConfig.warnings`(스크립트 디렉터리 없음, 감시 디렉터리 없음, Wi-Fi·WireGuard 전송의 루프백 리스너, `TrafficConfig.startup_warnings(target)` 의 WireGuard 포함 앱 선언 경고 3종)를 CLI 가 `serve`/`start` 전에 `설정 경고: …` 로 출력하고 엔진은 `warnings=` 로 받아 시작 시 1회 로그로 남긴다 |

### 13.2 후킹 서비스 상태 기계 (`xraygun/hooks/service.py`)

`HookState` = `idle`(미부착) · `connecting`(연결 중) · `waiting`(앱 대기) · `spawned`(기동 후 부착 중) · `attached`(부착됨) · `detached`(분리됨) ·
`error`(오류) (`STATE_KO`). 스크립트 상태 `SCRIPT_STATE_KO` = `pending` 대기 · `loading` 로드 중 · `loaded` 로드됨 · `unloaded` 해제 · `error` 오류 ·
`destroyed` 소멸 · `disabled` 비활성. 모든 전이는 `hook` WS 이벤트와 `category="hook"` 로그 한 줄을 남긴다.

| 전이 | 계기 | 동작·로그 |
|---|---|---|
| `idle` → `connecting` | `autostart` 이고 기기 연결 시 엔진 시작, `POST /api/hooks/attach`, 재부착 타이머, 기기 재연결 | `후킹 서비스 연결 시작: 기기 {device}, 대상 {package}, 모드 {mode}` |
| `connecting` → `waiting` | attach 모드에서 대상 앱 미실행(`Application.pid == 0`) 또는 첫 조회의 `ProcessNotFoundError`, `wait_for_app: true` | `대상 앱 미실행 ({package}) → 기기에서 앱 실행 후 자동 부착 (3초 주기 재확인)`; `WAIT_POLL_SECONDS = 3` 주기로 무제한 재확인, 재부착 시도 횟수를 소비하지 않음, `status.waiting_since` 기록 |
| `connecting` → `waiting` | `target.extra.process` 의 프로세스명이 미실행(중복 일치 아님) | `지정 프로세스 미실행 ({process}) → 기능 수행으로 프로세스 기동 후 자동 부착 (3초 주기 재확인), 주 프로세스 부착은 target.extra.process 제거`; 3초 주기 재해석, 시도 미소모; 숫자만인 문자열은 pid 로 해석 (B72) |
| `connecting` → `detached` (백오프) | `wait_for_app: false` 이고 앱 미실행 | `대상 앱 미실행 ({package}) → 앱 실행 후 자동 부착 대기 (hooks.wait_for_app: false, 백오프 주기 재확인, 최대 60초)`; `waiting` 으로 들어가지 않고 5·10·20·40·60초 백오프로 재확인, 시도 미소모 (B72) |
| `connecting` → `detached` (server-wait) | `ServerNotRunningError`, `access == "jailed"`, `NotSupportedError: Need Gadget…` | 13.3 진단 문구 + `frida-server 실행 후 자동 재접속 (30초 주기, 즉시 재시도: xraygun hooks attach)`; `SERVER_WAIT_POLL_SECONDS = 30` 폴링, 시도 미소모, 로그는 첫 실패와 10회마다(`SERVER_WAIT_LOG_EVERY`); `hooks.reconnect: false` 면 폴링 없이 `자동 재접속 비활성 (hooks.reconnect: false) → frida-server 실행 후 xraygun hooks attach 로 수동 재시도` (B65) |
| `waiting` → `connecting` → `attached` | 3초 재확인에서 pid 발견 | `앱 프로세스 탐지: pid {pid} → 부착 시작`, `후킹 세션 부착: pid {pid} ({process}) → 스크립트 {n}개 적용 시작` (stage `late`) |
| `connecting` → `spawned` → `attached` | spawn 모드: `spawn(identifier, **spawn_aux)` → `attach(pid)` → autorun 스크립트 순차 적용(stage `early`) → 모두 적용 또는 `resume_grace` 경과 시 `resume(pid)` | `앱 기동(일시 정지): pid {pid} → 초기화 전 스크립트 {n}개 적용`, `앱 재개: pid {pid} (스크립트 {loaded}/{n} 적용, {ms}ms)`. `target.extra.process` 는 attach 선택자이므로 spawn 은 항상 `target.package` 를 기동하고 `target.extra.process ({process}) 는 attach 모드 선택자 → spawn 모드는 패키지 {package} 기동` 을 1회 남긴다 (B72) |
| `spawned` → `detached` | 재개 요청의 연결 오류·시간 초과 | 아래 `앱 재개 보장` 에 따라 재개를 다시 요청한 뒤 세션을 닫음. `앱 재개 시간 초과 ({attach_timeout}초) → 기기·frida-server 상태 확인` 등 13.3 진단, 재부착은 attach 모드 |
| `spawned` → `error` | 기기가 재개를 거절(`PermissionDeniedError`, `NotSupportedError` 등) | 다시 요청해도 거절되면 앱을 종료하고 세션을 닫음. 13.3 진단, 자동 재부착 없음 |
| `attached`/`spawned` → `detached` | `session.on("detached", reason, crash)`(`application-requested` 제외) 또는 엔진의 기기 해제 | `후킹 세션 분리: reason={reason}`, 크래시 보고 저장, 스크립트 `destroyed`, 버퍼 유지, 연결 항목 전체 `trigger_checks(by="hook-end")` |
| `detached` → `connecting`/`waiting` | `reconnect: true` 이고 사유가 `application-requested` 가 아니면 `min(60, reconnect_delay × 2^(n-1))` 백오프 뒤 재확인 | `앱 프로세스 재탐지 → 재부착 시도 {n}/{max}`; 시도 횟수는 `attach()`/`spawn()` 자체 실패와 전송 오류(`TransportError`)를 항상 세고, 부착 전 단계(기기·앱 조회, 남은 앱 재개)의 실패는 재접속이 `connection-terminated` 또는 연결·부착·재개 실패로 시작했을 때만 센다(기기 소실·앱 미실행·frida-server 대기로 시작했으면 세지 않음). spawn 모드는 재기동하지 않고 같은 패키지의 attach 대기로 전환 (`재기동 감지 시 attach 모드로 부착 (초기화 구간 미관측)`) |
| `detached` → `error` | 시도 소진 | `재부착 {max}회 실패 → 수동 재시작 필요 (xraygun hooks attach)`; `reconnect_max: 0` 이면 `재부착 비활성 (hooks.reconnect_max: 0) → 수동 재시작 필요 (xraygun hooks attach)`. 시도는 이번 실행에서 부착된 적이 있거나 `attach()` 자체가 실패했을 때만 세므로 첫 연결(기기 미검출·frida-server 대기)은 소모하지 않으며, 재부착 요청 1건은 실패해도 한 번만 센다 (B72) |
| 임의 → `connecting` (새 세션) | `POST /api/hooks/restart`, `xraygun hooks restart`, 대시보드 `재시작` | 이전 세션 연결 항목 `hook-end` 평가 → 스크립트 해제 → 버퍼 비움(복원 없음) → 새 `session_id` 로 부착 (`후킹 세션 재시작: 새 세션 {new} (이전 관측 버퍼 초기화, 증적은 hooks/{old}/ 에 보존)`) |
| 임의 → `idle` | `POST /api/hooks/detach`, `xraygun hooks detach`, 엔진 종료 | 로드된 스크립트 `unload()`(`InvalidOperationError` 무시) → `session.detach()`, `eternalize()` 는 호출하지 않음 (`후킹 세션 종료 (요청)`) |
| `connecting` → `error` | 비일시적 실패(13.3 진단 표) 또는 `attach_timeout` 초과 | `후킹 서비스 오류: {diagnostic}` |

- 앱 재개 보장: `spawn()` 이 pid 를 돌려준 뒤 `resume()` 이 성공하기 전까지 서비스가 앱을 맡는다(`_suspended`). 그 사이 종료 요청·작업 취소·세션 분리·세션 닫기(버전 불일치 등)·예외가 나면
  `resume` 을 요청하고(`RELEASE_TIMEOUT` 4초) `{사유} → 일시 정지 프로세스 재개 (pid {pid})` 를 남긴다. 사유는 `기동 후 종료 요청`·`기동 후 부착 실패`·`기동 후 세션 분리`·`기동 후 세션 종료`·
  `기동 후 스크립트 적용 중단`·`기동 후 재개 실패`·`기동 대기 종료 뒤 기동 완료`.
  - 실패 처리: 연결 오류(`NO_ANSWER_ERRORS`)는 한 번 더 요청하고 `{사유}, 재개 불가 (연결 끊김) → 재연결 시 재개, …`, 응답 시간 초과는 `{사유}, 재개 응답 없음 (4초) → …`.
    두 경우는 요청이 처리됐는지 알 수 없으므로 종료하지 않는다(이미 재개된 앱을 종료하게 됨). 기기가 재개를 거절했을 때만 `kill` 을 요청한다(`{사유}, 재개 불가 → 일시 정지 프로세스 종료 (pid {pid})`,
    실패하면 `{사유}, 재개·종료 불가 → 앱이 멈춰 있으면 기기에서 강제 종료 후 재실행 (pid {pid})`). 다음 연결에서 거절된 경우의 사유는 `재연결`. `프로세스 없음`·`invalid PID` 응답과 프로세스가 끝난
    분리(`process-terminated`)는 재개·종료 대상이 아니다.
  - 남은 앱: 재개를 확인하지 못한 앱(`_stuck_apps`: 기기 id 와 pid)과 기동 응답을 잃어 pid 를 모르는 앱(`_lost_spawns`: 기기 id 별 1건, `앱 기동 응답 유실 (연결 끊김) → …`)은 `_resume_leftover` 가 재개한다
    (`재연결 → 일시 정지 프로세스 재개 (pid {pid})`). 기기 선택 직후·부착 직전·앱 대기의 재확인마다 부르며, 재개에 성공하거나 정지된 앱이 아닐 때만 부착한다. pid 를 모르는 앱은 `target.extra.process` 와
    무관하게 `target.package` 로 찾고, 기기가 기동을 늦게 마칠 수 있으므로(기기 측 상한 20초) 응답을 잃은 뒤 `SPAWN_SETTLE_SECONDS`(30초) 동안은 앱이 없거나 이전 프로세스만 보여도 다시 찾는다.
    부착·앱 대기가 돌지 않는 동안(`idle`·`error`·`hooks.reconnect: false`, 재접속 백오프 대기, 다른 기기에서의 앱 대기)에는 `_leftover_loop` 가 `LEFTOVER_POLL_SECONDS`(5초)마다 재개를 요청하고(응답은 부착할 때처럼 `attach_timeout` 까지 대기), 남은 앱이 없으면 끝난다(상태는 바꾸지 않음).
    이 요청과 `detach`·종료 때의 요청(`_release_leftover`)은 실패하면 기기를 새로 찾아 다시 보낸다(USB 를 다시 꽂으면 이전 기기 객체는 되살아나지 않음).
    기기는 기동할 때의 id 로 찾고(USB 기기가 2대 이상이어도 찾을 수 있음) 그 id 가 없으면 설정대로 찾는다(이때 USB 기기가 2대 이상이면 찾지 못함). 같은 기기가 다른 id 로 돌아올 수 있으므로(USB 시리얼 → 무선 adb 주소) id 가 다른
    기기에도 재개는 요청하지만, 그 기기가 거절해도 종료하거나 남은 앱을 지우지 않고, 그 앱을 찾는 앱 목록 요청이 실패하거나 `RELEASE_TIMEOUT`(4초)을 넘겨도 그 기기의 부착은 계속한다. 재개 요청에 답이 없으면 id 가 달라도 부착하지 않는다. pid 를 모르는 앱은 id 가 다른 기기에서 재개에 성공해도 기록을 남긴다(전에 frida 로 기동한 다른 앱일 수 있음).
    frida-server 는 접속이 끊겨도 앱을 정지 상태로 붙잡고 새 접속의 재개를 받는다. 이미 재개한 pid 의 요청은 효과 없이 성공하고, frida-server 가 기동하지 않은 pid 는 `invalid PID` 로 거절된다.
    같은 앱의 이전 기동이 끝나지 않아 거절된 요청(`already in progress`)은 응답 유실이 아니므로 `이전 앱 기동 요청 처리 중 → 기동 완료 후 부착` 으로 알리고 재접속 주기에 맡긴다.
  - 종료 순서: `spawn()` 요청은 호스트가 취소해도 기기에서 끝까지 처리되므로 취소하지 않고, `attach_timeout` 뒤 늦게 온 pid 도 재개한다. `stop()` 은 스크립트 해제보다 먼저 앱을 정리한다(`_settle_app`):
    진행 중인 기동·재개를 `STOP_APP_TIMEOUT`(5초)까지 기다리고, 남은 앱은 그 안에서 되풀이해 요청하며, 확인하지 못하면 `앱 기동·재개 응답 없음 (5초) → …` 또는 `종료 전 앱 재개 미확인 → …` 를 남긴다.
    이어서 증적을 기록하고, 세션 분리는 시작부터 `STOP_SESSION_LIMIT`(6.5초, 엔진의 서비스 종료 상한 8초보다 짧음)까지만 기다린다(`후킹 세션 종료 응답 없음 → 분리 확인 없이 종료`). 겹쳐 부른 `stop()` 은 같은
    정리를 함께 기다리고, 정리 작업이 밖에서 취소되면(Ctrl-C 재입력) 남은 정리를 이어서 한다. `stop()` 중의 명령은 409 `후킹 서비스 종료 중 → 서버 재시작 후 재요청`.
  - 서버 종료: `serve`·`start` 는 종료 신호를 받으면 열린 요청이 끝나기를 기다리기 전에 `Engine.begin_stop()` 으로 `stop()` 을 시작한다. 그 뒤로는 새 점검을 시작하지 않고(실행 슬롯을 기다리던 점검 포함), 실행 중이던 `hook.*` 스펙의 결과는
    버린다(먼저 분리된 세션 때문에 저장된 판정이 `관찰 스크립트 미적용` 으로 바뀌지 않게). 이때는 대시보드·TUI 가 닫혀 로그를 볼 수 없으므로 종료 중의 오류 로그(`Engine.stop_errors`, 마지막 상태 저장 실패 `종료 전 상태 저장 실패 (…) → …` 포함)를
    끝날 때 표준 오류로 출력한다. 정리 중에 다시 받은 SIGTERM 은 무시한다.
- 요청 직렬화: `attach|detach|restart|load|unload|reload|probe|import|post` 명령은 `command(action, *, script, mode, params, session)` 으로 하나의 명령 큐에서
  순서대로 처리되며 전이 중 충돌 요청은 409 `전환 진행 중 → 완료 후 재요청`, 부착 중 attach 는 409 `이미 부착된 세션 → 분리 후 재시도`.
- `reachable()`(잠금 없는 동기 읽기): `attached`·`spawned`·`waiting` 이면 참, `detached` 는 버퍼(복원 포함)에 이벤트가 있을 때만 참, `idle`·`connecting`·`error`
  는 거짓. adb·libimobiledevice 와 무관한 후킹 서비스 자체의 도달성이며 `hooks.remote`, adb 없는 호스트, Windows 의 iOS 기기에서도 `hook.*` 행을 실행하게 한다.
  `status().device_reachable` 은 이번 연결 시도에서 `query_system_parameters` 가 응답했는지(기기 분실 뒤 거짓)이며 `GET /api/device` 응답의 `engine` 객체 안 `hooks` 요약에도 실린다.
- 적용 예산: 스크립트는 정해진 순서로 하나씩 적용하고 `hooks.load_budget`(기본 120초)이 지나면 상태는 `attached` 가 되며 남은 스크립트는 백그라운드에서 계속
  적용된다(`적용 지연 스크립트 {n}개 → 백그라운드 계속`, 그동안 `scripts[].state == "pending"`). 스크립트별 `create_script`+`load`+`init` 은 머리말 `timeout`
  또는 `hooks.script_timeout` 안에 끝나야 한다. 적용 뒤 스크립트가 `init` 을 내보내면 `rpc(script, "init", stage, params)` 를 호출한다.
- `startup_terminated`: 부착·기동 5초 안에 `evidence` 없이 `process-terminated` 로 분리되면 참이 되어 모든 `hook.*` 가 확인필요를 돌려준다(13.9).
  `probe_outcome` ∈ `pending | terminated | callbacks | silent`: 프로브 적용 뒤 `grace_seconds`(기본 20, `PROBE_GRACE_DEFAULT`) 안의 세션 종료 → `terminated`,
  프로브 `finding` 수신 → `callbacks`, 적용됐으나 둘 다 없음 → `silent`.
- 크래시: `detached` 의 `crash`(없을 수 있음)와 `device.on("process-crashed")` 는 `hooks/<세션>/crash_<ts>.txt`(1 MiB 이하)로 저장하고
  `대상 프로세스 종료 (reason={reason}) → 런타임 보호(RASP) 또는 크래시 가능성, 증적 저장 완료 ({file})` 를 남긴다. 재부착 시 probe·technique 스크립트는 자동으로
  다시 적용하지 않는다(`프로브·우회 스크립트는 재부착 시 자동 적용하지 않음 → 필요 시 수동 적용`).
- `run_last` 순서: 머리말 `run_last: true` 스크립트는 autorun 집합에서 빠져 관측 스크립트 적용이 끝나고 `probe_gate()` 가 참이 된 뒤 별도 로더(`_run_last_loop`)가
  순차 적용한다. `probe_gate()` 는 run_last 스크립트를 세지 않으며(교착 방지) 게이트 전의 `ensure_loaded` 요청은 로더만 예약한다.
- 공유 훅 대상 규칙: 여러 관측 스크립트가 같은 메서드를 후킹할 수 있으므로 관측(observe) 스크립트의 해제·재적용은 가장 마지막에 적용된 것(`ScriptRuntime.load_seq`)
  만 허용하고 그 외는 409 `관측 스크립트 해제·재적용은 세션 재시작으로 수행 → xraygun hooks restart`. probe·technique·custom 은 제한 없음(항상 뒤에 적용).
  `hooks unload` 는 `manual_unloaded` 를 세워 `ensure_loaded`·재부착이 되살리지 않게 하고(`hooks load`·`probe`·`restart` 가 해제) 플러그인 행에는
  `[{name}] 수동 해제됨 (xraygun hooks load {name})` 줄이 남는다.
- 스레드 규칙: 서비스는 엔진 루프에서 동작하고 Frida 호출은 모두 `frida.aio`(드라이버) + `asyncio.wait_for` 이다. 메시지·로그 콜백은 루프 스레드에서 동기·비차단
  작업(브리지 응답 → 해석 → 마스킹 → 버퍼 → WS 배치 → 라우팅)만 하고, Frida 스레드에서 오는 `detached`·`lost`·`process-crashed` 는
  `loop.call_soon_threadsafe` 로 넘긴다(콜백 안의 Frida 동기 호출은 교착). 플러그인은 워커 스레드에서 잠금으로 보호된 동기 메서드만 쓴다.

`status()` 키 (`GET /api/hooks`, `snapshot["hooks"]`, WS `hook`): `enabled, state, state_ko, mode, detail, reachable, device_reachable, waiting_since,
device{id, name, type, os, api_level, arch, access}, frida{host, server, runtime, version_match, policy}, pid, process, session_id, attached_at, uptime_s,
reconnects, skew_ms, restored_from, restored_events, detached{reason, reason_ko, crash, ts}|null, scripts[], bypass_active[], probe_active,
counts{evidence, finding, verdict, log, file, progress, hello, invalid, legacy, dropped, restored}, signals{startup_terminated, probe_outcome,
probe_loaded_at, last_detach, reconnects, restored_seconds, skew_ms, api_level, os_version, frida_server}, diagnostic, evidence_dir, message`.
`scripts()` 원소 = `ScriptMeta.to_dict()`(`name, path, origin, platforms, mode, items, tests, autorun, run_last, priority, bridges, params, frida, description,
version, author, timeout, is_bundle, sha256, lint{errors, warnings}, disabled, disabled_reason`) + 런타임 `state, events, errors, loaded_at, line_offset, stale,
progress, bridges_loaded, error, load_seq`(로드 순서: 마지막으로 로드된 관측 스크립트만 해제 가능).

공개 메서드: `command(...) -> dict`, `status()`, `reachable()`, `scripts()`,
`events(scripts=None, since_seq=0, *, kinds=None, items=None, limit=1000) -> list[HookEvent]`, `event(ref)`(`"<세션>:<seq>"`, 버퍼 다음 jsonl 순으로 조회), `event_ref(ref)`(세션을 생략한 참조에 현재 세션을, 첫 부착 전이면 복원 이벤트의 원본 세션을 붙임; 증적 지정이 저장하는 참조),
`snapshot(scripts) -> BufferSnapshot`, `ensure_loaded(names, args=None) -> {name: pending|loading|loaded|error|unsupported-platform|disabled|unloaded}`(비차단, 필요 시
루프에 적용 예약; `hooks.disabled` 와 `autorun: false` 인 probe·technique 는 적용하지 않음; `unloaded` 는 운영자가 `hooks unload` 로 내린 스크립트로 명시적
`load`·`probe`·`restart` 전까지 재적용·재부착 자동 적용에서 제외), `resolve_scripts(refs, platform)`(타 플랫폼 참조는 조용히 제외, 없는
참조는 `KeyError`), `reset_item(item_id)`(라우팅 디바운스만 비움, 버퍼 유지), `on_scripts_changed(paths)`, `probe_gate()`(부착 상태이고 autorun 관측 스크립트가 모두
적용을 마쳤을 때 참), `lint(paths=None) -> list[LintResult]`.

### 13.3 드라이버, 기기·프로세스 선택, 진단

- 드라이버(`xraygun/hooks/driver.py`): 서비스는 `frida` 를 직접 import 하지 않고 `FridaDriver` 프로토콜(`frida.aio` 이름을 따른 `version`, `enumerate_devices`,
  `get_device`, `get_usb_device`, `add_remote_device`, `query_system_parameters`, `enumerate_applications`, `enumerate_processes`, `get_frontmost_application`,
  `attach`, `spawn`, `resume`, `kill`, `detach`, `create_script`, `load`, `unload`, `post`(동기·비차단), `rpc`, `list_exports`, `on_message`, `on_log`,
  `on_detached`, `on_device_lost`, `on_process_crashed`, `compile_check(source, name)`)만 쓴다. 구현은 `RealFridaDriver`(frida.aio), `DemoFridaDriver`(픽스처 재생),
  `FakeFridaDriver`(테스트). 예외는 클래스 이름(`ServerNotRunningError`, `ProtocolError`, `ProcessNotFoundError`, `InvalidArgumentError`, `TimedOutError`,
  `NotSupportedError`, `PermissionDeniedError`, `InvalidOperationError` 등)으로 판별해 실제·가짜 대역을 같은 규칙으로 처리한다. `import frida.aio` 실패는
  `FridaUnavailable` → 상태 `error`, 진단 `frida 패키지 미설치 → pip install 'xraygun[hooks]' (frida 17.x, 기기 frida-server 와 동일 버전)`.
- 기기 선택 순서: `hooks.remote`(`add_remote_device(remote, token=remote_token)`, id `socket@host:port`) → `target.device`(adb 시리얼·UDID,
  `get_device(…, timeout=device_timeout)`) → 첫 USB 기기(`get_usb_device`, USB 기기가 2대 이상이면 `error` `USB 기기 2대 이상 → target.device 에 adb 시리얼
  또는 UDID 지정`). 이어서 `query_system_parameters` 로 `os.id`(대상 플랫폼과 다르면 `대상 플랫폼 불일치: 기기 OS {os} ≠ target.platform {platform}`),
  `api-level`, `arch`, `access`(`jailed` 면 비루팅·비탈옥 또는 frida-server 미응답 진단)를 읽는다. frida-core 는 Android 를 adb 서버, iOS 를 usbmuxd
  로 접속하므로 서비스는 엔진의 adb/libimobiledevice 백엔드를 쓰지 않는다. 엔진의 `on_device(False)` 는 자체 기기가 여전히 도달 가능하면 3초 뒤 재확인
  힌트로만 취급한다.
- 프로세스 선택: `target.extra.process`(pid 정수 → `attach(pid)`, 이름 → fnmatch, 중복 일치는 `프로세스명 중복 일치 ({names}) → target.extra.process 를 정확한
  이름 또는 pid 로 지정`), 없으면 `target.package`. Android 다중 프로세스 앱은 패키지 이름과 같은 주 프로세스만 부착하고 나머지는 1회 안내
  (`보조 프로세스 {n}개 미계측: {names} → target.extra.process 로 선택 가능`). 자식·spawn 게이팅과 `eternalize()` 는 쓰지 않는다.
- 버전 정책: 부착마다 첫 `hello.fridaVersion` 을 호스트 `frida.__version__` 과 비교해 `hooks.version_policy` 가 `strict` 면 `error`, `warn`(기본)이면 경고와
  `frida.version_match: false`, `ignore` 면 로그만(`warn`·`ignore` 는 서버 버전이 바뀔 때와 `hooks restart` 로 시작한 새 세션에서만 문구를 남김). 기기·호스트 시각 차이 `skew_ms = hello.deviceNow − 수신 시각` 이 2초(`SKEW_WARN_MS`)를 넘으면
  `기기·호스트 시각 차이 {s}초 → 귀속 창 보정 적용`.
- 진단 표(`diagnose(exc)`, 상태·문구): `InvalidArgumentError: device not found` → `detached` 백오프 `기기 미검출 ({id}) → adb devices / idevice_id -l 로 연결 확인,
  hooks.device_timeout 조정`; `ServerNotRunningError` → `server-wait`(`detached` + `frida-server 연결 실패 → …` + 30초 주기 자동 재접속 문구, B65); `ProtocolError` → `error` `frida-server 프로토콜 불일치 → 호스트
  frida {host} 와 동일 버전의 frida-server 설치 필요`; `NotSupportedError(jailed)`·`access == "jailed"` → `server-wait`; `ProcessNotFoundError` → 재탐지(3회) 또는 중복 일치 `error`,
  프로세스명 선택자가 미실행이면 `waiting`(`지정 프로세스 미실행 …`, B72);
  `TimedOutError` → `detached`(spawn 은 `앱 기동 대기 시간 초과 ({attach_timeout}초, 기기 측 20초 제한) → 패키지명·기기 상태 확인`, 재개는 `앱 재개 시간 초과 ({attach_timeout}초) → 기기·frida-server 상태 확인`); `ExecutableNotFoundError`,
  `PermissionDeniedError`, `AddressInUseError`, 지원하지 않는 세션 옵션 → `error`; `TransportError`·`connection-terminated` → `detached` 후 재접속;
  `InvalidOperationError`(이미 소멸) 무시; `OperationCancelledError` → `후킹 작업 취소 (요청)`. 모든 스크립트가 적용 실패하면 `attached` 상태에 진단
  `로드된 스크립트 없음 → xraygun hooks lint 로 구문 확인`. 점검자용 문제 해결 표는 docs/HOOKS.md 19절.

### 13.4 스크립트 탐색·머리말·적용 순서·검증 (`xraygun/hooks/scripts.py`)

- 출처와 순서: (1) 내장 `xraygun/hooks/builtin/*.js`(`importlib.resources`, `_` 로 시작하는 `_prelude.js` 제외) 중 `hooks.builtin` 이 고른 것 —
  `auto`(체크리스트에서 대상 플랫폼에 적용되는 항목의 `hook.*` 스펙 `scripts`/`script` 합집합, `auto_builtin_set(items, platform)`), `all`, `none`, 이름 목록 —
  그리고 파일 접미사(`_android`/`_ios`, 없으면 양쪽) 기준 플랫폼; (2) 프로젝트 `hooks.scripts_dir` 바로 아래와 한 단계 하위의 `*.js`(이름순).
  `_`·`.` 로 시작하는 파일과 `.disabled` 파일은 `비활성` 으로만 목록에 오르고, 2 MiB 초과는 거부(`스크립트 크기 초과(2 MiB) → 번들 분할`), UTF-8 BOM 제거.
  프로젝트 스크립트의 `name` 이 내장과 같으면 내장을 대체(`내장 스크립트 대체: {name} → {path}`), `hooks.disabled` 이름은 양쪽에서 제외.
- 참조 형식(`resolve_ref`, YAML `scripts`·CLI `--script`·`hooks load`): `builtin:<이름>`, `<이름>`(프로젝트 우선 → 내장, 플랫폼 접미사 생략 가능), 경로
  구분자가 있는 프로젝트 기준 경로. 없으면 `후킹 스크립트 없음: {ref} → xraygun hooks list 로 확인`. 점검자 동작(`hooks load`, `hooks probe`)은 `auto` 필터와
  무관하게 내장 전체에서 찾는다.
- 머리말: 첫 40줄 안의 `// @xraygun <키>: <값>`(정규식 `^\s*//\s*@xraygun\s+(?P<key>[a-z_]+)\s*:\s*(?P<value>.*?)\s*$`, 첫 줄 `#!` 건너뜀). 키 `name, platforms,
  mode(observe|probe|technique|custom), items, tests, autorun, run_last, priority(0–99, 기본 50), bridges(java,objc,swift|auto|none), params(한 줄 JSON 또는
  k=v;k2=v2), frida(>=17 또는 >=17.26), description(200자), version, author, timeout(5–300)` (`HEADER_KEYS`). 기본값: 내장 `mode: observe`, 프로젝트 `custom`;
  `autorun` 은 observe/custom 참·probe/technique 거짓; `run_last` 는 probe 참. 머리말 없는 파일은 `mode=custom, autorun=true, items=[], bridges=auto` 로 받고
  이름은 `sanitize_name(stem)`(소문자, `[a-z0-9_]` 외 `_`, 연속 축약, 양끝 제거, 숫자 시작 `s_`, 64자). ESM 번들(첫 줄 U+1F4E6 마커, `ESM_MARKER` 는 런타임에
  `chr(0x1F4E6) + "\n"` 로 생성)은 사이드카 `<파일>.js.json` 이 같은 키를 담고, 없으면 `mode: custom, autorun: false, platforms: 양쪽`. 표와 예시는 docs/HOOKS.md 4절.
- 적용 순서: (1) autorun observe 내장과 observe/custom 프로젝트 스크립트를 `priority` → 이름 순, (2) probe 는 `hook.probe` 의 `auto_load`·`xraygun hooks probe`·
  점검자 동작으로만 적용하며 `probe_gate()` 가 참일 때(관측 스크립트 적용 완료, 부착 `delay_seconds` 경과), (3) technique 는 점검자 동작으로만, 항상 마지막.
  공유 훅 대상 규칙: 이미 적용된 스크립트의 `load` 는 재적용(`스크립트 재적용: {name} (관측 버퍼 유지)`), probe·technique·custom 은 언제든 해제·재적용 가능,
  observe 는 가장 마지막에 적용된 것만 가능하고 그 외는 409 `관측 스크립트 해제·재적용은 세션 재시작으로 수행 → xraygun hooks restart`(같은 Java 메서드를
  여러 스크립트가 후킹할 때 앞선 스크립트의 해제가 뒤 훅을 끊을 가능성 대비, 실기기 수용 절차로 완화 여부 결정).
- 재스캔: `scan_scripts()` 는 디렉터리별로 `(경로, 크기, mtime_ns)` 캐시를 두고 바뀐 파일만 다시 해석한다. 서비스 시작, `hooks list/lint`, 입력 감시 통지 때
  실행되며 적용 중인 스크립트가 바뀌면 다시 검증하고 `stale: true` 와 `스크립트 변경 감지: {name} → xraygun hooks load {name} 또는 xraygun hooks restart 로 적용`
  을 남긴다(자동 재적용 없음). `ensure_loaded` 는 캐시된 카탈로그만 읽는다.
- 검증(`lint_script(path_or_source, name)` → `LintIssue(level, line, message)`, 서비스 `lint(paths)` → `LintResult(name, path, ok, issues, sha256)`; `xraygun hooks
  lint`, 서비스 시작, 감시 통지, 모든 적용 직전): (1) 머리말 해석(`머리말 키 알 수 없음: {key}`, `items 형식 오류: {value}`, 형식 오류 키별 문구, 알 수 없는 항목 ID
  경고), (2) ESM 번들이면 구문 단계를 건너뛰고 정보 `ESM 번들 → 프리루드 미적용, 메시지 스키마 직접 준수 필요`, (3) 고전 스크립트는 `frida.attach(0)` 시스템
  세션의 `compile_script`(QuickJS 컴파일만, 워커 스레드, 프로세스당 1개 세션)로 `훅 스크립트 구문 오류 {file}:{line} → {message}`; frida 가 없거나 `attach(0)`
  이 불가하면 경고 `구문 검사 생략 (frida.attach(0) 불가: {reason}) → 정규식 검사만 수행`, (4) Frida 16 → 17 휴리스틱(`Module.*` 정적 API, `Memory.read*/write*`,
  `enumerate*Sync`, 콜백형 `enumerateModules({…})`, GumJS 미지원 전역 `TextDecoder/TextEncoder/atob/btoa/fetch/structuredClone`), (5) `mode: observe` 의
  `xr.finding(`/`xr.verdict(`/`"kind": "finding|verdict"` → 오류 `관측 스크립트는 finding/verdict 송신 불가 → mode: custom 또는 probe 지정`, (6) 브리지·플랫폼
  일관성(`bridges=java 는 Android 전용`), (7) `recv(...).wait()` 경고, (8) 머리말 `frida` 요구 미충족 → `Frida 버전 요구 미충족 ({req}) → 스크립트 건너뜀`, (9) 템플릿 자리표시자
  (`lint_placeholders`: 주석 줄·줄 끝 `//` 주석 밖의 `__UPPER__` 토큰, `__XRAYGUN__`·`__BRIDGE_GLOBALS__` 제외) → 토큰마다 오류 `템플릿 자리표시자 미치환:
  {token} → 실제 값으로 교체 후 재검사`(오류가 있는 스크립트는 자동 적용·`ensure_loaded`·재부착에서 제외, `hooks load` 는 422), (10) 머리말 `tests` 의 MASTG
  테스트 ID(`lint_test_refs`: 색인에 없는 ID, 단일 플랫폼 스크립트의 다른 플랫폼 테스트, 자리표시자 테스트만 인용 → 경고).
  결과는 sha256 과 규칙 판 `LINT_RULES_VERSION = 3` 기준으로 `evidence_dir/hooks/lint-cache.json` 에 캐시된다. 적용 요청의 lint 오류는 REST 422 `{"detail": "훅 스크립트 검증 실패", "issues": [...]}`.
- 템플릿: `TEMPLATES = ("basic", "java-method", "objc-method", "native-export")`(파일 `xraygun/hooks/templates/<이름>.js`, 자리표시자 `__NAME__`, `__PLATFORMS__`,
  `__ITEMS__`, `__MODE__`; 본문의 `__CLASS__`·`__METHOD__`·`__SELECTOR__`·`__EXPORT__`·`__TAG__` 는 작성자가 채움). `xraygun init`·`xraygun hooks init` 은
  `hooks/README.md`(`HOOKS_README`)와 `hooks/example_observe.js.disabled`(`EXAMPLE_SCRIPT_DISABLED`)를 덮어쓰지 않고 만든다. 내장 스크립트는 프로젝트로
  복사하지 않는다(이름으로 참조).

### 13.5 브리지와 스크립트 조립 (`xraygun/hooks/bridges.py`)

Frida 17 은 `Java`/`ObjC`/`Swift` 전역을 내장하지 않는다. `assemble_source(meta, user_source, cfg, init_const) -> (source, line_offset)`:

- ESM 번들 → 그대로(`line_offset = 0`, 프리루드 없음, 파라미터는 `script.post({"type": "xraygun:init", …})` 로 전달).
- 고전 스크립트 → `const __XRAYGUN__ = {...};` 한 줄 + 브리지 블록 + `_prelude.js` + 사용자 소스. `__XRAYGUN__` = `{params, script, session, stage, platform,
  package, apiLevel, osVersion, frida, maxEvents}`, 파라미터 병합 순서 머리말 `params` < `hooks.params[이름]` < 스펙 `args`. 머리말 `params` 에 `pii_markers`
  키를 선언한 스크립트에는 서비스가 `traffic.pii_markers` 값을 넣는다(위 세 출처가 값을 주면 그 값 우선).
- 브리지 블록(`hooks.bridges`): `lazy`(기본, `LAZY_PRELUDE`) — 머리말 `bridges` 가 허용한 전역에 접근자를 설치하고 첫 접근 시 `{"type": "frida:load-bridge",
  "name": …}` 를 보낸 뒤 `recv("frida:bridge-loaded").wait()` 로 기다리며, 서비스의 메시지 처리기가 대기열·await 없이 즉시 `script.post({"type":
  "frida:bridge-loaded", "filename", "source"})` 로 응답한다(루프는 절대 막히지 않음); `prepend`(`wrap_prepend`) — 선언된 번들을 `(function () { <번들>
  Object.defineProperty(globalThis, '<Name>', { value: bridge }); })();` 로 앞에 결합; `none` — 넣지 않음. `line_offset` 만큼 런타임 오류·콘솔 줄 번호를
  되돌리고 가상 파일 이름은 `/xraygun/<이름>.js`.
- 번들 출처: `hooks.bridges_dir` → 내장 사본 `xraygun/hooks/bridges/{java,objc,swift}.js`(frida-tools 14.13.1, `MANIFEST.json` sha256 검증, 불일치 시
  `브리지 번들 해시 불일치: {file} → 패키지 재설치 권고`) → 호출 시점에 찾은 설치된 `frida_tools/bridges/` → 없으면 `none`(`브리지 번들 없음 → 패키지
  재설치 또는 hooks.bridges_dir 지정`). 프리루드는 `Java`/`ObjC`/`Swift` 를 읽지 않고(`typeof` 도 접근자를 호출함) `Object.getOwnPropertyDescriptor` 로만
  상태(`absent|served|loaded`)를 보며, 서비스는 응답한 `frida:load-bridge` 를 `scripts[].bridges_loaded` 에 기록한다.
- 런타임 `ReferenceError: '(Java|ObjC|Swift)' is not defined`: `bridges: none` 으로 적용된 스크립트는 `lazy` 로 1회 자동 재적용(`{Java|ObjC|Swift} 브리지 미탑재 스크립트 →
  로더가 브리지 자동 주입 (Frida 17 호환 모드): {name}`), 이미 `lazy`/`prepend` 면 스크립트 `error`(`브리지 미탑재 ({name}) → hooks.bridges 설정 확인 (현재 {mode})`).

### 13.6 메시지 규약 `xraygun.hook/1` 과 마스킹 (`xraygun/hooks/protocol.py`)

전송은 스크립트의 `send(payload[, data])` → 드라이버 `on_message` → `parse_message(script, message, data)`. `console.*` 출력은 로그 처리기로 와서 `log`
이벤트가 되고 잡히지 않은 JS 오류(`type: error`)는 level `error` 로그 + 스크립트 `errors` 증가. 모든 종류에 `schema, kind, script, seq, ts, tid` 가 있으며
`KINDS = ("hello", "evidence", "finding", "verdict", "log", "file", "progress")`:

| kind | 필수 | 선택·상한 | 수집기 동작 |
|---|---|---|---|
| `hello` | `fridaVersion, runtime, pid, arch, platform, deviceNow` | `bridges{Java\|ObjC\|Swift: absent\|served\|loaded}` | `frida.server/runtime`, 버전 정책, 세션 첫 hello 의 `skew_ms`, 로그 `스크립트 적용: {script} (Frida {ver}, {runtime})` |
| `evidence` | `api`(≤ 160), `args`(≤ 32개 × ≤ 512자) | `ret`(≤ 512), `tags`(≤ 16, `^[a-z0-9:_-]{1,40}$`), `test`(`MASTG-TEST-\d{4}`), `items`, `backtrace`(≤ 24 × ≤ 200), `extra`(깊이 ≤ 3, ≤ 4 KiB), `module` | 마스킹 후 버퍼; `(api, sha1(args))` 중복은 `count`·`last_ts` 증가(새 태그는 합집합, 라이브 관측이면 `items` 힌트를 그 값으로 갱신해 이전 스크립트 버전이 기록한 복원 힌트 대체); 판정 재실행을 일으키지 않음 |
| `finding` | `status`(pass\|review\|fail), `summary`(≤ 300, `→` 없으면 판단 절 보강) | `items, test, api, args, tags, backtrace, extra` | probe·custom·technique 만 수락, observe 는 `log(warn)` 1회로 강등; 라우팅 트리거 |
| `verdict` | `item`, `status`, `summary` | `test`, `evidence`(≤ 40줄), `extra` | custom 만, 머리말 `items` 의 항목만(그 외 `verdict 대상 항목이 머리말 items 에 없음: {item}`); (스크립트, 항목)별 최신 유지; 라우팅 트리거 |
| `log` | `level`(debug\|info\|warn\|warning\|error), `msg`(≤ 1000) | — | `<script>.log`; info 이상은 엔진 로그(`hook` 분류, 스크립트당 초당 20건, 초과 `… 외 {n}건 생략`) |
| `file` | `name`(`^[A-Za-z0-9._-]{1,80}$`), `mime`(≤ 80), 바이너리 `data` 또는 `extra.text` | `items, test, note(≤ 300), size` | `hooks/<세션>/<스크립트>/<seq:06d>_<name>` 저장(`hooks.max_file_bytes` 초과 시 생략 로그), 텍스트 MIME 은 저장 전 마스킹, `UNSAFE_FILE_EXTENSIONS`(`.html .htm .js .mjs .svg .xml .xhtml .shtml`) 이름에는 `.txt` 추가 |
| `progress` | `phase`(init\|hooked\|idle\|error\|unsupported) | `hooked, failed, detail(≤ 200), done, total` | `scripts[].progress`; `error`/`unsupported` 는 플러그인 증적 줄 `[{script}] {detail}` |

- 검증 실패(알 수 없는 종류, 필수 필드 누락, 형식·상한 위반)는 `counts.invalid` 증가와 스크립트당 처음 3건의 로그 `잘못된 메시지 ({사유}) → 스키마 xraygun.hook/1
  확인 [{script}]` 뿐이며 저장하지 않는다. `schema` 가 없는 페이로드(규약을 모르는 `send()`)는 `evidence{api: "send", args: [json ≤ 1 KiB], tags: ["raw"]}` 와
  `counts.legacy` 로 보존한다.
- 마스킹(`mask_text`/`mask_event`, 루프 스레드에서 버퍼 적재 전, 설정 불가): `args`·`ret`·`summary`·`msg`·`extra`·`note`·`evidence` 의 모든 문자열을 프로젝트
  `SENSITIVE_PATTERNS`(`checks/adb.py`) + 이메일·UUID/IDFA·ANDROID_ID(16자리 16진)·16자리 카드·주민등록번호 패턴으로 `<masked:N>`(길이 보존, 스킴 접두 유지)
  치환한다. `traffic.pii_markers` 값(4자 이상)은 패턴 마스킹 전에 `<marker:k>` 로 바꾸며 값은 어디에도 저장하지 않는다. 스크립트 쪽 `xr.maskLike` 는 1차 처리이고
  호스트 처리가 기준이다. 원문은 `ItemState.results`, jsonl, WS, UI 어디에도 도달하지 않는다. 프로브 스크립트는 인자·반환 데이터의 길이와 해시만 보낸다.
  JWT(JWS 헤더.클레임[.서명], JWE 5구간)는 헤더(JWS 는 클레임까지)가 JSON 객체로 해석될 때 토큰 전체를 한 구간 `<masked:N>` 으로 가린다(`flows.masking.mask_jwts`
  와 같은 규칙의 사본; 서명 조각이 남지 않음, 긴 문자열 안의 토큰도 대상). 공용 `SENSITIVE_PATTERNS` 의 JWT 패턴도 서명 구간까지 포함한다. 제어 문자(C0·DEL·C1,
  줄바꿈·탭·CR 제외)와 양방향 서식 문자는 저장 전에 `\\xNN`/`\\uNNNN` 표기로 바꾼다(`models.TEXT_CONTROL_CHARS_RX`; `backtrace` 도 같음).
- 유입 상한: 스크립트별 `RateGate`(초당 `HOOK_EVENT_RATE` = 500건, 순간 허용 1000건)가 `evidence`·`log`·`file`·legacy·console 메시지를 해석 전에 제한한다
  (브리지 요청·`hello`·`progress`·`finding`·`verdict`·오류는 예외). 초과분은 `counts.dropped` 에 더하고 스크립트당 1회 `후킹 이벤트 유입 과다 ({script}: 초당 500건
  초과) → 초과분 폐기` 를 남긴다. `<script>.jsonl`·`<script>.log` 는 파일당 `JSONL_MAX_BYTES`(64 MiB), `file` 종류 증적은 세션당 `FILES_MAX_BYTES`(256 MiB)까지
  기록하며 상한에 닿으면 파일 기록만 멈추고(버퍼 축적은 계속) 1회 로그를 남긴다(`SessionWriter.capped`). `storage_writes_android` 는 자체 `prefs_rate`(50/s)를 둔다.
- 버퍼(`ScriptBuffer`): 스크립트별 `deque(maxlen=hooks.max_events)` 의 `HookEvent`, 중복 표 `(api, args 해시) → (seq, count, first_ts, last_ts)`, 카운터,
  스크립트를 가로지르는 단조 증가 `seq`(플러그인 커서 1개), 축출 시 `dropped`, `threading.Lock`(루프 쓰기·워커 읽기, 읽기는 사본). `verdicts` 는
  `(script, item) → HookEvent`.
- `HookEvent` 필드: `seq, ts(기기 epoch ms), script, kind, api, args, ret, tags, test, items, backtrace, extra, module, status, summary, item, level, msg, name, mime,
  path, count, first_ts, last_ts, restored, session`. `BufferSnapshot`: `events, verdicts, counts, signals, attached_seconds, events_total, bypass_active,
  probe_active, session_id, restored_from, skew_ms, files, script_states, dropped`(`attached_seconds` 는 실시간 부착 시간 + 복원 세션 시간; `events_total` 은
  `BufferSet.app_events()`: 앱 동작에서 나온 `APP_EVENT_KINDS` = evidence·finding·verdict 만 세고(복원·legacy 포함) `hello`·`progress`·`log` 는 제외하는 부재 판정
  근거, `status().message` 의 관찰 건수는 버퍼 전체).
  `SessionSignals`: `startup_terminated, probe_outcome, probe_loaded_at, last_detach, reconnects, restored_seconds, skew_ms, api_level, os_version, frida_server`.

### 13.7 후킹 증적·복원·병합

- 세션 id `hk-<YYYYmmdd-HHMMSS>-<pid>` 는 첫 부착 때 정해지고 attach 모드 재부착은 같은 id 를 유지한다(`session.json.attachments[]`). `hooks restart` 만 새 id 를
  만든다.
- 레이아웃 `evidence_dir/hooks/<세션>/`: `session.json`(schema `xraygun.hooks/1`: `package, device, platform, started, attached_seconds, skew_ms, restored_from,
  attachments, timeline(전이 시점 상태, 최근 50건), mode, frida{host, server}`), `<script>.jsonl`(마스킹 이벤트 1줄씩; 중복 병합 건수는 100회 단위마다 즉시, 그 사이 변화는
  `flush_counts()`(10초 주기·`close()`)가 `{"kind": "evidence_count", "ref": seq, "count": n, "last_ts"}` 줄로, 이월한 파일의 새 경로는 `{"kind": "evidence_path", "ref": seq, "path"}` 줄로 기록, 1초 또는 200줄마다 flush), `<script>.log`, `<script>/<seq:06d>_<name>`(파일 증적),
  `crash_<ts>.txt`(1 MiB 이하). `evidence_dir/hooks/lint-cache.json` 은 세션 밖. 경로는 `evidence_dir` 기준 POSIX 상대 경로로 기록되어 `GET /evidence/…` 로
  열린다. 서비스 시작 시 최신 `hooks.keep_sessions`개(기본 20 = `HOOK_SESSIONS_KEEP`, 1–1000) 세션 디렉터리만 남기되 다음 세션은 개수와
  무관하게 보존한다(`_protected_sessions` → `prune_sessions(exclude=)`): 상태 파일이 참조하는
  세션(지정 증적, 현재 점검 결과, 메모. 판정 이력 `history` 는 제외; `referenced_sessions`), 손상된 상태 파일의 보존본(`.bak`)이 있으면 그 시각까지 시작한 세션, 앱·기기별 복원 후보(`restore_hours` 이내
  최신 `RESTORE_TRIES` = 3개), 남는 최신 세션의 `restored_from`, 남는 세션의 `file` 이벤트가 아직 가리키는 원본 세션(이월 전 형식·이월 실패). `merged_sessions` 는
  재시작마다 길어지는 이력이므로 보존 근거로 쓰지 않는다. 보존할 세션을 정하지 못하면(상태 파일이나 남는 세션의 jsonl 읽기 실패 등) 그 시작에서는 아무것도 삭제하지 않는다
  (`후킹 세션 정리 오류: … → 이번 시작은 정리 생략`).
- 복원: 서비스 시작(`xraygun serve` 재시작, `hooks run`)에서 `hooks.restore_hours > 0` 이면 `package` 와 `device.id` 가 현재 대상과 같고 `started` 가
  `restore_hours` 안인 가장 최근 `session.json` 을 골라 `<script>.jsonl` 을 버퍼에 재생한다(중복 표 재구성, 새 `seq` 는 복원 최대값 위에서 이어짐,
  `HookEvent.restored = True`). `status.restored_from`, `counts.restored`, `signals.restored_seconds`(이전 부착 시간, 부재 판정 기준에 합산)가 채워지고
  `후킹 관측 복원: 세션 {old}, 이벤트 {n}건 ({age}시간 전) → 새 세션 {new} 에 병합` 을 남긴다. `hooks restart` 는 복원하지 않는다.
- 복원 시점·체인(구현): 복원은 `run()` 에서 카탈로그 준비·오래된 세션 정리 뒤, 부착 전(`앱 대기` 중에도) 수행한다(`_restore_at_start`). `target.device` 가 비어
  있으면 기기 조건 없이 같은 패키지의 최신 세션을 고르고, 최신 3개 후보를 차례로 시도하며 이벤트가 없는 세션은 건너뛴다. 세션 id 는 첫 부착 때 정해지며 그때
  버퍼에 있는 복원·병합 이벤트(스크립트별 최신 `max_events`건)가 원래 순서대로 새 세션의 `<script>.jsonl` 에 함께 기록된다(`_carry_events`: 다음 복원이 체인을
  다시 따라가지 않도록). `file` 증적은 부착·앱 재개를 늦추지 않도록 배경 작업(`_carry_files`)이 새 세션 디렉터리로 이월하고, 옮긴 파일마다 `evidence_path` 줄을 남긴다
  (`SessionWriter.adopt_files`, 워커 스레드: 하드 링크, 불가하면 새 파일 증적의 상한과 별도로 세션당 256 MiB 까지 복사, 실패분은 원본 경로 유지). `session.json` 의
  `attached_seconds` 는 누적값(이 세션의 `live_seconds` + 복원·병합 세션의 `restored_seconds`), `merged_sessions` 는 버퍼에 병합된 세션 id 목록(복원·`hooks import`·
  그 세션들이 이미 병합한 세션)이며 부착 중 주기적으로 갱신된다. 같은 초에 재시작해 디렉터리가 겹치면 세션 id 에 `-n` 접미사가 붙는다(`unique_session_id`).
- 병합 규칙(구현): `hooks import` 는 세션 id 형식(`SESSION_ID_RX`, `session_dir` 로 `evidence_dir/hooks/` 아래만)을 검사하고 현재 세션·이미 병합된 세션을
  409 `이미 병합된 후킹 세션: {id}`, 체인이 겹치는 세션을 409 `이미 병합된 후킹 세션 포함: {ids} → 겹치지 않는 세션만 병합 가능` 으로 거부한다. `event(ref)`
  (`<세션>:<seq>`)는 세션이 비어 있거나 현재 세션이면 버퍼(없으면 현재 jsonl), 다른 세션이면 그 세션의 jsonl 만 조회한다(복원으로 seq 가 다시 매겨진 버퍼를 보지 않음).
- 병합: `xraygun hooks import SESSION_ID` / `POST /api/hooks/import {"session"}` 는 지정 세션의 관측을 현재 버퍼에 합친다(`후킹 관측 병합: 세션 {id}, 이벤트
  {n}건 → 현재 세션 {cur}`; 없음 404 `복원할 후킹 세션 없음: {id}`, 다른 패키지 409 `패키지 불일치: {pkg} ≠ {target}`).

### 13.8 라우팅 (`protocol.Router`)

- 바인딩 표: 서비스 시작 시 브리지의 `hook_specs()` 에서 `hook.observe`/`hook.probe` 스펙의 `scripts`/`script`(해석 후 이름) → `(항목, 스펙 이름)` 과
  프로젝트 스크립트 머리말 `items` 로 만든다.
- `finding`·`verdict` 도착: 대상 항목 = 메시지 `items`(또는 `verdict.item`), 없으면 머리말 `items`. 바인딩된 `(항목, 스펙)` 마다 잠금 항목은
  `잠금 항목 {item} → 후킹 관측은 버퍼에만 축적, 판정 미변경` 1회 로그, 해당없음은 무시, 그 외는 항목별 2초 디바운스 뒤
  `bridge.trigger_checks(item, {spec}, by="hook")`. 바인딩 없는 항목은 `미연결 항목 {item} ({script}) → autobind 비활성 또는 체크리스트 스펙 없음, 로그로만 기록`.
- `evidence`·`log`·`file`·`progress` 는 트리거하지 않는다(주기 재평가가 반영). 세션 종료(분리·요청 분리·재시작)는 바인딩된 모든 항목에
  `trigger_checks(by="hook-end")` 를 1회 보내 부재 기반 판정이 실제 세션 길이로 확정되게 한다.

### 13.9 `hook.*` 플러그인 의미론 (`xraygun/checks/hook.py`)

공통 전제(`_preamble`, 위에서부터 첫 일치):

| 조건 | 결과 |
|---|---|
| `ctx.hooks is None` | skip `후킹 서비스 비활성(hooks.enabled: false) → 후킹 점검 미수행` |
| 상태 `error` | error `후킹 서비스 오류: {diagnostic}` |
| `attached` 외 상태이고 세션 버퍼가 비었으며 복원 없음 (`idle`·`connecting`·`waiting`·`spawned`, 버퍼 없는 `detached`) | skip `후킹 세션 미부착({state_ko}: {detail}) → 부착 후 재평가` (`waiting` 은 `후킹 세션 미부착(앱 대기: {package} 미실행) → 앱 실행 후 재평가`) — 항목의 스펙이 이 행뿐이면 `미점검`(조건 미충족), 다른 결과가 있으면 기존 집계 유지 |
| `detached` 이고 버퍼 있음, 또는 복원 버퍼 있음 | 계속 평가 (증적 둘째 줄 `세션 분리({reason}, {ts}) → 분리 전 관측 버퍼로 평가`, 복원 시 `복원 세션 {old} 포함 ({n}건)`) |
| `signals.startup_terminated` | review `앱 시작 직후 세션 종료(process-terminated) → 계측 탐지 대응 가능성, RESILIENCE-10/19 참조, 우회 스크립트 적용 후 재시도` |
| 우회 보류(아래) 이고 `evidence_only` 아님 | review `우회 스크립트 {names} 적용 중 → 판정 보류, 해제 후 재평가` (`evidence_only` 행은 계속 평가하고 증적에 `우회 스크립트 {names} 적용 중 → 증적 전용 행, 판정 영향 없음`) |

- 우회 보류(설계 결정 D1): 내장 우회(technique) 스크립트는 제공하지 않는다. 점검자가 `mode: technique` 로 저장한 스크립트를 적용하면 이름이 `status.bypass_active`
  에 들어가고, `hook.observe` 행은 (a) `bypass_active` 중 스펙 `suspend_on` 의 정확한 이름 또는 fnmatch 글롭(예: `bypass_root_*`, 대소문자 무시)과 일치하는 것이
  있거나 (b) 적용 중인 technique 스크립트의 머리말 `items` 가 그 항목을 지목하면 보류된다. `flow.pinning` 의 보류는 13.13.
- 스크립트 해석: `scripts`(목록) 또는 `script`(문자열) → `svc.resolve_scripts(refs, platform)`(플랫폼 접미사 보완, 타 플랫폼 참조 제외). 남는 것이 없으면 skip
  `{플랫폼} 대상 스크립트 없음 (스펙 scripts: {refs}) → {플랫폼} 는 howto 의 수동 절차로 점검`(`PLATFORM_LABEL`: Android·iOS; 참조 자체는 모두 존재하는 경우로 양
  플랫폼 항목에 한쪽 플랫폼 스크립트만 지정된 내장 체크리스트의 STORAGE-03·PLATFORM-12/15/16·CODE-12 iOS 행이 여기 해당), 없는 참조는 error
  `스크립트 없음: {ref} → xraygun hooks list 또는 hooks/ 디렉터리 확인`.
  `svc.ensure_loaded(names, args)` 결과를 증적 줄로 바꾼다(`[{name}] 적용 실패: …`, `[{name}] hooks.disabled 로 비활성`, `[{name}] 수동 해제됨 (xraygun hooks load {name})`,
  `[{name}] 대상 플랫폼 미지원 → 이 플랫폼에서는 적용 대상 아님`, `[{name}] 수동 적용 대상 (xraygun hooks load {name})`); 전부 비활성이면 skip, 전부 실패면 error
  `후킹 스크립트 적용 실패 → xraygun hooks lint 로 구문·브리지 확인`. 요약·증적 줄은 생성 지점에서 한 줄로 정리된다(`models.single_line`: 줄바꿈 `\\n`·`\\r` 표기,
  제어 문자 `\\xNN`·`\\uNNNN` 표기; `flow.*` 도 같음).
- 주기 재평가: 모든 `hook.*` 스펙은 주기 스펙(`interval` 15–30, `timeout` 30)이며 실행마다 `ensure_loaded` + `snapshot(names)` 으로 세션 버퍼 전체를 다시
  평가한다(멱등). 판정은 늦게 `pass → fail` 로 바뀔 수 있고 존재 기반 테스트는 `review → pass` 로 올라간다. 같은 입력이면 서버 재시작 뒤에도 복원 버퍼로 같은
  판정을 낸다.
- `hook.observe` 파라미터: `scripts`/`script`(하나 필수), `args`(스크립트 파라미터), `fail_tags`, `review_tags`, `pass_tags`, `fail_tags_unless`, `patterns`
  (`{regex, desc}`, `api`·인자·반환값 대상), `pattern_status`(`fail`|`review`, 기본 fail), `other_status`(`review`|`pass`|`ignore`, 기본 review), `absent_status`
  (`pass`|`review`|`fail`, 기본 review), `absent_summary`, `summary_fail`/`summary_review`/`summary_pass`(자리표시자 `{n}` 이벤트 수, `{k}` 해당 상태 분류 수,
  `{u}` 고유 이벤트 수, `{d}` 폐기 수(실제 유실), `{e}` 버퍼 밖 수(링 버퍼에서 밀려났으나 jsonl 보존), `{s}` 부착 초, `{tags}` 상위 태그 3개, `{apis}` 상위 API 3개,
  `{scripts}`; `→` 가 없으면 기본 판단 절 보강; `absent_status: pass` 의 `absent_summary` 판단 절은 없음·미사용·미적용·정상·안전·양호로 끝날 수 없음 — 검증기 규칙),
  `min_session_seconds`(120), `duration`(0 = 세션 전체, 양수면 최근 N초), `keep`(30), `evidence_only`(false), `suspend_on`.
- 분류(후보 이벤트별 첫 일치): `finding` 의 status → `fail_tags` 일치 `fail`(세션 어디든 `fail_tags_unless` 태그가 있으면 `review`) →
  `patterns` 일치 `pattern_status` → `review_tags` → `pass_tags` → 그 외 `other_status`(`ignore` 는 집계 제외). 후보 = `items` 가 비었거나 이 항목을 담은
  이벤트(`duration` 적용). 판정: 항목 `verdict` 상태들과 분류 결과를 합친 최악값 `fail > review > pass`(`verdict` 가 (공동) 최악이면 그 최신 요약, 관측 증적이 더 나쁘면 분류 요약이
  앞서고 더 나은 `verdict` 는 증적 줄 `스크립트 판정({status}) … → 관측 증적({final})이 우선`, B66); `evidence_only` 는 항상 `review`. 분류된 이벤트가 없으면 부착 `min_session_seconds` 이상이고 세션 이벤트가 1건 이상일 때 `absent_status`(`absent_summary`, 기본
  `관련 API 호출 미관측(세션 {s}초) → 기능 수행 후 재점검`), 아니면 review `관찰 {s}초, 앱 이벤트 {n}건 → 세션 지속 후 재평가`. 기본 요약: fail
  `후킹 관찰 {n}건 중 취약 패턴 {k}건 ({tags}; {apis}) → 취약 동작 관측`, review `후킹 관찰 {n}건 (판정 보류 패턴 {k}건; {tags}) → 증적 수동 확인`, pass
  `후킹 관찰 {n}건, 취약 패턴 없음 → 관측 범위 내 이상 없음`.
- `hook.probe` 파라미터: `script`(기본 `hook_detection_probe_<platform>`), `targets`, `grace_seconds`(20), `delay_seconds`(120), `auto_load`(false), `keep`. 미적용 →
  review `프로브 미적용 → xraygun hooks probe 또는 대시보드 프로브 실행 후 재평가 (런타임 보호 앱은 세션 종료 가능)`; `auto_load: true` 면 `probe_gate()` 가
  참이고 부착 `delay_seconds` 가 지난 뒤 `command("probe")` 를 1회 요청; 적용 뒤 `terminated` → pass `프로브 적용 직후 세션 종료(reason=…, {ms}) → 방어 대응
  관측 (우회 가능성은 별도 평가)`, `callbacks` → fail `민감 API {apis} 후킹 성공, 콜백 데이터 수신 {n}건 → 런타임 무결성 검증 부재`(증적에 `flow.* 에서 부착 직후
  서버 통보 요청 여부 확인`), `silent` → review `대상 민감 API 미호출 → 로그인·암복호화 기능 수행 후 재점검`.
- `ctx.state`: `since`(집계 시작), `session_id`, `last_seq`, `seen`(sha1 집합 ≤ 500, `신규` 표시). `pending` 초기화는 `ctx.state` 를 비우고
  `svc.reset_item(item_id)` 를 호출하지만 관측 버퍼는 지우지 않는다(관측 이력은 세션 증적; 새로 보려면 `hooks restart`). 세션 id 가 바뀌면 `seen`·`last_seq`
  만 다시 시작한다.
- 증적(최신순, `keep` 줄 이하, 엔진 상한 40): 첫 줄 `집계 시작 {since} | 세션 {id} | 관측 {s}초 | 이벤트 {n}건 (중복 제거 {u}건, 폐기 {d}건[, 버퍼 밖 {e}건 (파일 보존)])`(`BufferSnapshot.evicted`, D6), 분리·복원 줄,
  스크립트 문제 줄, 이벤트 `[hh:mm:ss] 복원 신규 {api}({args}) → {ret} [{tags}] ×{count}`(`복원`·`신규` 는 해당할 때만, `×{count}` 는 2 이상일 때) + 들여쓴 백트레이스 3줄 이하, 끝 줄 `증적 파일: hooks/{세션}/{script}.jsonl`.
  `data` = `session_id, restored_from, scripts, events, unique, dropped, counts{fail, review, pass, other}, tags(상위 10), bypass_active, signals{startup_terminated,
  probe_outcome, last_detach, restored_seconds}, files`(jsonl 과 `file` 증적, 대시보드 증적 파일 링크).

### 13.10 플로우 모델 (`xraygun/flows/model.py`)

- `Flow`: `id`(`f-` + dedupe 키 sha1 앞 12자), `kind`(`FLOW_KINDS` = `http | websocket | tls_failed | tls_ok | tcp`), `session`(`cap-…` 또는 None),
  `source{tool, version, kind(live|har|burp_xml|burp_log|caido_json|caido_csv|mitm), file, index, listener, extra}`(`kind: live` 의 `tool` 은 mitmproxy 애드온
  `mitmproxy`, Burp 전송 확장 `burp`, Caido 전달 플러그인 `caido`; `listener` 는 클라이언트 연결의 `sockname` 을 `attribution.format_listener` 로 만든
  `host:port`, IPv6 는 `[주소]:포트`(대괄호·영역 표기 제거, IPv4 사상 → IPv4, `traffic.proxy_listen` 과 같은 표기)), `ts`(요청 시작 epoch 초), `ts_end`,
  `client{ip, port, mode?, tls, tls_version, cipher, sni, alpn}`, `server{host, ip, port, tls_version, cipher, alpn, cert_fingerprint, cert_subject, cert_issuer}`,
  `request{method, scheme, host, port, path(마스킹 쿼리), query[[k, v]], url(마스킹), http_version, headers[[k, v]](순서·중복 유지, 마스킹), body}`|None,
  `response{status, reason, http_version, headers, body}`|None, `error{msg, ts}`|None, `websocket{messages, from_client, close_code, samples(≤ 10, 마스킹)}`|None,
  `host_class`, `first_party_source`(`config|api_hosts|static|none`), `attribution{level, score, methods[], foreground_app, socket_owner?, wireguard?, hook_match?}`, `tags`, `jwt[{where, alg, typ, exp,
  iat, nbf, aud, age_hours, kid, claims_text(partial 전용), fp}]`, `sensitive_hits["[설명] <마스킹 발췌>"]`, `markers["marker:k" 또는 "marker:k (urlencoded|json-escaped|base64)"]`
  (값은 저장하지 않음), `ca_trust`(수집 시점 세션 값), `bypass_active`(수집 시점 적용 중 technique 스크립트), `count`(병합된 중복 수), `mask_mode`, `extra`
  (`tcp`: `{messages, bytes_client, bytes_server}`). `Body` = `{present, streamed, size, sha256(원본 전체 본문), content_type, encoding(utf-8|base64|None),
  truncated, preview(마스킹, ≤ body_preview), file(flows/bodies/<sha[:2]>/<sha>.txt, 마스킹 전체 ≤ body_limit)}`.
  근거 객체(있을 때만): `socket_owner{uid, packages[], local, remote, state, match(app|shared|other|unknown), ts, owner_uid?, reason?}`(기기 소켓 표 행,
  `local`·`remote` 는 IPv6 면 `[주소]:포트`; `owner_uid`·`reason` 은 SDK 샌드박스 uid 의 소유 앱 uid·사유, `reason` 은 격리 프로세스 uid 의 판별 불가 사유),
  `wireguard{peer, apps[], match(app|shared|other|unknown), mode}`(WireGuard 앱별 터널), `hook_match{script, event(<세션>:<seq>), api, kind(url|connect), target,
  delta_ms}`(후킹 접속 조인). `client.mode` 는 애드온이 보낸 프록시 모드 종류(`regular`, `wireguard`, `reverse` 등), `client.port` 는 클라이언트 소스 포트.
  중복 병합·늦은 근거 상향(`merge_attribution`)은 점수가 높은 쪽 수준을 쓰고 `methods` 는 순서 유지 합집합, 근거 객체는 먼저 기록된 값 유지.
- `TAGS`(수집 시 도출): `cleartext, ws_cleartext, tls_legacy, weak_cipher, token_in_url, basic_auth, jwt, jwt_alg_none, jwt_no_exp, cookie_insecure,
  cookie_nohttponly, cookie_nosamesite, no_store_missing, pii, marker, decrypted, handshake_failed, third_party, ip_literal, version_check, plaintext_json,
  consent_before`. 표시 문자열 `FLAG_KO`, `KIND_KO`(HTTP · WebSocket · TLS 실패 · TLS 협상 · TCP), `HOST_CLASS_KO`(1차 · 1차(정적) · 제3자 SDK · OS · 추적 ·
  IP 리터럴 · 미분류), `ATTRIBUTION_KO`(확정 · 높음 · 중간 · 낮음 · 제외), `CA_TRUST_KO`(시스템 저장소 · 사용자 저장소 · 미설치 · 미확인), `IMPORT_KIND_KO`.
- `kind = "tcp"` 는 애드온의 `tcp_end`/`tcp_error` 이벤트와 `.mitm` 의 TCP 플로우에서만 생긴다(`request = response = None`, 클라이언트 TLS 가 없으면 `cleartext`).
  HAR·Burp·Caido 내보내기에는 TCP 플로우가 없다.
- `CaptureSession`(`flows/sessions.json`, 머리 `{"schema": "xraygun.sessions/1", "sessions": [...]}`): `id`(`cap-<YYYYmmdd-HHMMSS>`, 시뮬레이션 `cap-demo`),
  `name, started, ended, ended_reason(operator|server-stop|replaced|None), auto, device, platform, app, proxy{tool, listen, transport}, ca_trust(system|user|none|
  unknown), ca_hash, ca_fingerprint, tls_floor_lowered, tweaks(ssl-kill-switch|trust-user-certs-module|자유 문자열), bypass_active, hook_session_id, skew_ms,
  markers[{kind: consent|phase, label, ts}], notes, flows, tls_failures, proxy_reachable`. 한 번에 하나만 활성.
- `flow_summary(flow)`(REST 목록·WS 행): `{id, ts, kind, method, scheme, host, port, path, status, http_version, tls_version, tls_failed, host_class, attr,
  score, session, tags, sensitive, size, source_tool}`.

### 13.11 플로우 저장소 (`xraygun/flows/store.py`)

- 메모리: `deque(maxlen=traffic.max_flows)` 의 `Flow`(본문은 미리보기만) + id·dedupe 색인 + 증분 호스트 인벤토리(`{count, first_ts, last_ts, classes,
  tls_failed, decrypted, cleartext, sensitive, sessions}`), `threading.RLock`(루프 쓰기, 워커 읽기는 잠금 안에서 사본). 축출 수 `evicted`.
- 중복 병합 키: 실시간 mitmproxy 는 `("live", flow_id)`, `tls_failed_client` 는 `(SNI 또는 서버 주소, 클라이언트 ip·port, 초 단위 ts)`,
  `tls_established_client` 는 `(SNI, TLS 버전, 암호군)`, 가져오기는 `sha1(kind|method|마스킹 URL|ts ms|요청 본문 sha256|status)`. 중복은 `count` 증가·
  `ts_end` 갱신·태그와 귀속 병합(`stats.deduped`), `websocket_message` 는 핸드셰이크 플로우의 `websocket` 블록을 갱신한다.
- 영속화(`traffic.persist`): `evidence_dir/flows/flows.jsonl`(첫 줄 `{"schema": "xraygun.flows/1", "created"}`, 마스킹 `Flow` 1줄씩, 0.5초 또는 100줄마다 flush,
  256 MB 에서 `flows.<n>.jsonl` 로 회전해 5세대 보관), `flows/bodies/<sha[:2]>/<sha>.txt`(마스킹 전체 본문 ≤ `body_limit`, 내용 해시로 중복 제거),
  `flows/sessions.json`, `flows/imports.json`(파일 sha256·mtime·오프셋, 재가져오기 방지), `flows/device_state.json`(기기 쓰기 기록, 13.15). 시작 시 최신
  `max_flows` 줄을 다시 읽고(`트래픽 복원: {n}건 (flows.jsonl)`), 열린 채 남은 세션은 `server-stop` 으로 닫는다. 서버 없이 저장소를 여는 오프라인 가져오기
  (`xraygun flows import -p`)는 `reload(close_open=False)` 로 열린 세션과 활성 표식을 그대로 두고 적재 단계에서 `sessions.json` 을 다시 쓰지 않으며(D4),
  `sessions.json` 을 아직 읽지 않은 저장소의 `save_sessions()`(`run()` 전 `stop()`·수집으로 `close()`·flush 가 불린 경우)는 메모리에 없는 디스크 세션과
  디스크의 활성 표식을 보존해 합친 뒤 쓴다 (이전: 빈 목록으로 덮어써 캡처 세션 기록·`ca_trust` 단계가 사라짐, 엔진 시작 직후 종료에서 재현),
  `save_imports()` 는 디스크의 `imports.json` 기록과 합쳐 저장한다(메모리에 없는 파일의 기록과 더 늦은 `ts` 의 기록은 디스크 쪽 유지). 시작과 회전 때 `prune_bodies(bodies_max_mb)`
  가 어느 세대에도 참조되지 않는 본문 파일과 가장 오래된 파일을 지운다(`트래픽 본문 저장소 정리: {n}개 {mb}MB 회수`).
- 메서드: `append(flow) -> bool`, `extend`, `get(flow_id)`,
  `query(*, session, host, kind, scheme, status, tag, attr_min, since, until, q, limit=200, offset=0, order="desc") -> (total, list[Flow])`, `stats(session=None)`,
  `hosts(session=None)`, `snapshot_for(session=None, min_score=0.6, include_os_noise=False, hosts=None) -> list[Flow]`,
  `select_session(policy="current", *, ca_trust=None, tls_floor_lowered=None, exclude_tweaks=())`, `body(flow_id, which)`, `start_session(**fields)`,
  `stop_session(session_id=None, reason="operator")`, `resume_session(session_id)`, `update_session(session_id=None, **fields)`, `mark(kind, label=None, ts=None)`,
  `active_session()`, `sessions()`, `import_records()`, `prune_bodies(max_mb)`, `reload(*, close_open=True)`, `close()`,
  `flow_trust_counts(session_id)`(수락 시 CA 신뢰 상태별 플로우 수), `retag_ca_trust(session_id, value, *, only_unknown=False)`(세션 플로우의 `ca_trust`
  재기록, 바뀐 id 목록). `query` 의 `since`/`until` 은 epoch 초 또는 ISO 8601(`flows.model.parse_iso`: 7·9자리 소수 초, `±HHMM`, 기본형을 3.10 에서도 읽도록
  정규화)이며 해석할 수 없는 값은 `FlowQueryError`(400 `since 값 형식 오류: {value} → ISO 8601 또는 epoch 초`).
- 세션 선택자: `snapshot_for(session=None)` 은 세션과 무관한 전체 플로우, `"unsessioned"` 는 세션 밖 플로우만, `"cap-…"` 은 그 세션, 목록은 합집합.
  `select_session(policy)`: `current` = 활성 세션, 없으면 가장 최근 종료 세션; `latest` = 가장 최근 종료 세션; `ca_trust=`·`tls_floor_lowered=` 를 주면 그 값이
  같고 `tweaks` 에 `exclude_tweaks` 가 없는 가장 최근 세션(활성 또는 종료); 없으면 None.
- 세션 수명: `start` 는 활성 세션이 자동 세션이면 `replaced` 로 닫고 새로 열며, 점검자 세션이 활성이면 409 `진행 중인 캡처 세션 {id} → 먼저 종료`. `resume ID` 는
  종료된 세션을 다시 연다(다른 점검자 세션 활성 시 409, 자동 세션은 `replaced`). `stop` 은 `operator`(활성 세션이 없으면 409 `진행 중인 캡처 세션 없음 →
  xraygun flows session start`), 엔진 종료는 `server-stop`. id 를 직접 주는 시작은 `cap-YYYYmmdd-HHMMSS` 형식만 받고(400) 이미 있는 id 는 409
  `캡처 세션 id 중복: {id} → xraygun flows session resume {id}`.
- `stats()` 키: `enabled, flows, in_memory, sessions, active_session, by_kind, by_class, by_attribution, cleartext, tls_legacy, handshake_failed_hosts,
  decrypted_first_party_hosts, pii_flows, token_in_url, last_ts, sources, imports, evicted, deduped, invalid, watch_dir, evidence_dir("flows"), hosts, tls_failed,
  sensitive, unsessioned, warning`(활성 캡처 세션이 없으면 미세션 플로우 수신 여부와 무관하게 `캡처 세션 없음 → xraygun flows session start`, 그 외 null;
  5분 주기 경고 로그는 미세션 플로우가 실제로 들어온 뒤에만). 트래픽 `status()` = `stats()` +
  `enabled, description, first_party_hosts, first_party_source, received_any, operator_session_started, ca_trust, ca_trust_ko, queue, tracker_list, mask_mode,
  attribution_sources` (`attribution_sources` 는 13.12 상향 근거 상태).

### 13.12 플로우 서비스 (`xraygun/flows/service.py`): 수집·가져오기·분류·귀속·트리거

- 실시간 수집 `async ingest(events, *, session=None, source_ip=None) -> IngestReport{accepted, rejected[{index, reason}], session}`: 이벤트 봉투(dict, 알려진
  `event` 이름, `id`)만 검사하고 원본 배치를 `asyncio.Queue(1000)` 에 넣는다(가득 차면 429 `수집 대기열 포화 → 애드온 배치 간격 증가`). 정규화
  (`parsers.normalize_event`: `response, error, websocket_message, tls_failed_client, tls_established_client, tcp_end, tcp_error`)와 마스킹(`derive_and_mask`)은
  `_ingest_worker` 하나가 배치 단위로 `asyncio.to_thread` 에서 수행하고 저장소 추가·WS·트리거 판단만 루프에서 한다. 애드온의 `derived` 블록(원문에서 미리
  추출한 JWT 정보·토큰 쿼리 키·`public_key_params`)은 서버가 다시 뽑을 수 없는 값만 병합한다(`Flow.jwt` 항목 `fp: None`, `token_in_url`). 공개 API 키 형식
  (`masking.PUBLIC_API_KEY_RX`: `AIza`+35자, `pk.…`, `pk_live_`/`pk_test_`)의 쿼리 값은 마스킹한 뒤 키 이름만 `flow.extra.public_key_params` 에 남겨 `flow.session` 이
  세션 토큰과 구분한다(SEM-07; 전체 마스킹 모드의 애드온은 원문을 보는 쪽에서 `derived.public_key_params` 로 전달).
- 파일 가져오기
  `async import_file(path, *, kind=None, session=None, responses=None, force=False) -> ImportReport{kind, file, file_sha256, imported, merged, skipped, invalid, elapsed_s, notes}`:
  지정한 `kind` 가 내용 판별 결과와 다르면 먼저 400 `형식 불일치: --kind {kind} 지정, 파일 판별 결과 {형식 라벨}({판별 형식}) → --kind
  생략(자동 판별) 또는 --kind {판별 형식}`, 같은 내용(sha256 일치)을 이미 가져왔으면 `force` 가 없을 때 가져오지 않고 노트 `같은 내용(sha256 일치)의 파일
  이미 가져옴: {file} ({ts}) → 건너뜀 (플로우 중복 계수 방지, 다시 가져오려면 xraygun flows import --force 또는 REST 본문 force: true)`. NUL 이 든 경로·해석할
  수 없는 경로는 허용 범위 밖으로 본다(`import_allowed` False → REST 400).
  워커 스레드 + `IMPORT_TIMEOUT_S = 300`(초과 시 `가져오기 시간 초과 (300초) → 파일 분할`, 부분 결과 유지), 200건 단위로 저장, 30초 넘게 걸리면
  `가져오기 {file} {s}초 소요`. 형식(`detect_kind`: 확장자 다음 첫 2 KiB 내용): `har`(HAR 1.2, `{name,value}`·`[name, value]` 헤더, base64 본문,
  `_webSocketMessages`, `_error`, BOM 무시, `traffic.import_max_mb` 상한 —
  `가져오기 파일 크기 상한 {mb}MB 초과 → 분할 내보내기 또는 .mitm 스트림 사용 (traffic.import_max_mb)`), `burp_xml`(Burp "Save items" XML, Burp 의 1차 경로; 사전
  검사가 `<!ENTITY`·`SYSTEM` 선언을 거부 — `Burp XML: 엔티티 선언 포함 → 가져오기 거부` — 한 뒤 `iterparse` 스트리밍, base64 또는 CDATA 원문 HTTP 메시지를
  `parse_raw_http_message` 로 해석), `burp_log`(Burp 프로젝트 로깅 텍스트, 실험 기능: 형식 추정·순서 기반 응답 매칭, 노트
  `Burp 로그 형식 추정 해석 → 응답 매칭은 순서 기반, 실측 샘플로 검증 필요`, `source.extra.experimental`), `caido_json`/`caido_csv`(Caido 내보내기, base64 `raw`),
  `mitm`(mitmproxy 플로우 파일; `mitmproxy.io` 를 가져올 수 없으면 `MITM_MISSING` = `.mitm 가져오기는 mitmproxy 패키지 필요 (Python 3.12 이상,
  pip install 'xraygun[traffic]') → 3.10/3.11 은 별도 환경(pipx install --python 3.12 mitmproxy)의 mitmdump -nr 재생 또는 HAR 로 내보내기`; `[traffic]` extra
  (mitmproxy 12)는 Python 3.12 이상에서만 설치되므로 3.10/3.11 은 별도 환경의 `mitmdump -nr` 재생 또는 HAR 내보내기로 대체). REST
  경로는 `traffic.import_dirs`·프로젝트 `base_dir`·`evidence_dir` 안이어야 하고(400
  `가져오기 경로 허용 범위 밖 → traffic.import_dirs·프로젝트·증적 디렉터리만 허용`) CLI 직접 모드(`-p`/`--demo`)는 제한이 없다. 세션 미지정이면 플로우 시각을
  포함하는 세션 → 활성 세션 → 세션 없음 순으로 배정한다. 결과는 `imports.json` 에 기록된다(`import_records()`).
- 감시 디렉터리(`traffic.watch_dir`): `watchfiles.awatch`(없으면 15초 mtime 폴링), 패턴 `*.har *.xml *.json *.csv *.mitm *.txt *.log`, 3초 정지 뒤 가져오기,
  `imports.json` 의 `(경로, 크기, mtime, sha256)` 로 재가져오기 방지, Burp 로그·커지는 `.mitm` 은 바이트 오프셋에서 이어 읽음. 로그 `트래픽 가져오기: {file} →
  {imported}건 (중복 {merged}, 거부 {invalid})`(`category="flow"`).
- 마스킹(`flows/masking.py`, 도출 후 마스킹, `Flow` 생성 전): 헤더 — `MASKED_HEADERS`(authorization, proxy-authorization, cookie, set-cookie, x-api-key 등)와
  이름이 자격증명을 뜻하는 헤더는 스킴 유지 후 `<masked:N>`, `set-cookie` 는 속성(`Secure`, `HttpOnly`, `SameSite`, `Expires`, `Max-Age`, `Domain`, `Path`)을
  두고 값만 마스킹; URL — `TOKEN_PARAM_RX` 키(token, access_token, session, password, code 등)의 값과 20자 이상 base64url 경로 구간(태그 `token_in_url`
  먼저 기록); 본문 — `pii_markers` 일치(원문·URL 디코딩·JSON 이스케이프 해제·base64 디코딩 변형, 기록 `marker:k (encoding)`) → `SENSITIVE_JSON_KEY_RX` 키 값 →
  `scan_sensitive` 패턴(`sensitive_hits`, 태그 `pii`); 바이너리 본문은 텍스트로 저장하지 않고(`<binary N bytes>`) `traffic.scan_binary` 면 출력 가능 구간
  (6자 이상)을 마커·패턴으로 검사해 `(binary 추출)` 표기로 남긴다(확인필요 상한). JWT 정보(`extract_jwt_info`)는 원문에서 먼저 뽑고(`iss`/`sub` 마스킹),
  `partial` 모드의 `claims_text` 도 마커·민감 패턴으로 가린다. 원본 전체 본문의 `sha256`·`size` 는 그대로 둔다. 마스킹을 끄는 값은 없다.
- 호스트 분류(`flows/hosts.py`, 순서): `traffic.first_party_hosts`(출처 config) → `target.api_hosts`(api_hosts) → 정적 점검 결과에서 모은 앱 호스트
  (`source.grep` URL, NSC 도메인, ATS 예외 도메인; `app_static`, 출처 static) → `SDK_HOST_SUFFIXES`(추적 목록 일치 시 `tracker`, 아니면 `third_party_sdk`) →
  `OS_NOISE_SUFFIXES` 와 `traffic.ignore_hosts`(`os_noise`) → `traffic.tracker_list`(DuckDuckGo TDS·Exodus JSON·평문 도메인 목록, 내장 목록 없음) → IP 리터럴 →
  `unknown`.
- 귀속 점수(`flows/attribution.py`): `exact` 1.0(소켓 소유자가 대상 앱 UID, 또는 대상 앱 단독 WireGuard 앱별 터널), `strong` 0.8(세션 안 ∧ 1차/1차(정적) 호스트 ∧
  전면 앱 일치 또는 샘플러 없음, 공유 UID(대상 앱 포함), 후킹 접속 조인), `probable` 0.6(세션 안 ∧ OS 소음 아님 ∧ 전면 앱 일치 또는 샘플러 없음), `weak` 0.4(세션
  밖 또는 호스트 분류만 일치), `excluded` 0.1(OS 소음·제외 호스트 또는 ±2초 내내 다른 앱이 전면). `methods[]` 에 근거(`session`, `listener`, `client_ip`,
  `host_class:first_party`, `foreground`, `ua:app`, `sni`, `uid:<패키지>`, `uid_shared:<uid>`, `uid_other:<패키지|uid>`, `wireguard:<피어>`,
  `wireguard_shared:<피어>`, `wireguard_other:<피어>`, `hook_connect`)를 남긴다. `listener` 는 `source.listener` 와 `traffic.proxy_listen` 의 (호스트, 포트)
  정규화 키(`attribution.listener_key`: 대괄호·IPv4 사상·전개형 IPv6·대소문자·끝 점 무관)가 같을 때 붙는다 (P14 이전 저장 표기 `::1:8080` 도 `[::1]:8080` 과
  같은 리스너, 모든 인터페이스 표기 `0.0.0.0`·`::`·`*` 는 일반 값으로 비교). 플러그인은 `score ≥ traffic.min_attribution` 만 판정에 쓰고 `귀속 불확실 {n}건 제외`
  를 표시한다. 전면 앱 샘플러(`traffic.foreground_sampler`, 기본 false)는 캡처 세션 중 1초마다 Android `dumpsys activity activities` 를 읽는다(iOS 는 미적용 안내).
- 상향 근거 3종(`Attributor._apply_sources`; 수준은 낮추지 않고 세션 밖 플로우는 `weak` 상한, 근거 키는 처음 기록한 값 유지):
  - 소켓 소유자 UID(`traffic.uid_lookup`, Android): 수집 시 클라이언트 소스 포트가 있고 클라이언트 주소가 루프백이 아닌 세션 안 실시간 플로우를 조회 대기(15초,
    최대 3회)에 넣고 최대 1초 간격으로 `deviceproxy.android_socket_table`(셸 `cat /proc/net/tcp /proc/net/tcp6 /proc/sys/kernel/random/boot_id 2>/dev/null`, 머리글이 없으면
    `_root_access` 로 `adb root`·`su -c` 의 같은 cat; 반환 `{rows, access, boot_id, error}`, `boot_id` 는 `parse_boot_id` 로 UUID 형식 줄만)을 읽는다. 관측 시각은
    소켓 표를 읽은 직후 (`pm`·`dumpsys` 조회 시간 제외). 행 일치 조건: 로컬 포트 = `client.port`, 로컬 주소 = `client.ip`(IPv4 사상 IPv6 정규화), 리스너(`source.listener`: 정규 모드는 프록시 주소, WireGuard
    모드는 원 목적지)의 포트·지정 주소 = 원격 포트·주소, 관측 시각이 플로우 시작 −5초부터 끝 +60초 안(TIME_WAIT 의 uid 0·inode 0 행과 LISTEN 행 제외, 관측 180초 보관).
    창 안 후보가 서로 다른 소켓(inode·uid)이면 플로우 구간 [시작, 끝] 안의 관측만 쓰고 그것도 없거나 엇갈리면 근거 없음, 고른 관측은 구간에 가장 가까운 것.
    UID → 패키지는 `android_package_uids`(`pm list packages -U`, 다중 사용자 `--user N`, 구 버전은 `dumpsys package` 의 `appId=`/`userId=`; 표에 없는 앱 대역 UID
    (appId 10000–19999)가 처음 보이면 즉시, 그 밖의 미확인 UID 는 30초 간격, 조회가 이어지면 300초마다 재조회하고 새 표에 나온 사용자의 항목을 교체
    (`Attributor.set_packages(uid_map, replace=True)`)이며 `match`: 대상 앱 단독 `app` → `exact`, 대상 앱 포함 공유 UID `shared` → `strong`, 다른 앱 `other` →
    근거만, 재조회 뒤에도 표에 없는 앱 UID(`Attributor.mark_unmapped`)와 시스템·루트 UID `unknown` → 근거만 (재조회 전 앱 UID 는 판단 보류).
    SDK 샌드박스 UID(appId 20000–29999, `Process.getSdkSandboxUid` = 앱 UID + 10000)는 `attribution.owning_app_uid` 로 소유 앱 UID(UID − 10000)의 패키지를
    쓰고(`packages_for`, 즉시 재조회·보류 규칙도 소유 앱 UID 기준) 근거에 `owner_uid`·`reason`(`SDK 샌드박스 프로세스 (소유 앱 uid N)`)을 남긴다.
    격리 프로세스 UID(`is_isolated_uid`: appId 99000–99999, 앱 zygote 격리 90000–98999)는 패키지 표 대응이 없어 재조회 없이 `unknown` 근거와
    `reason`(`격리 프로세스 uid (소유 앱 정보 없음, 판별 불가)`)만 남긴다. 대시보드 `attributionEvidenceRows` 는 사유를 판단(`→`) 앞에 표시.
    패키지 표를 한 번도 얻지 못하면(첫 조회 전, `pm`·`dumpsys` 무응답) 소유자 판단을 보류(근거 없음, `unknown` 으로 굳히지 않아 후킹 조인 상향을 막지 않음)하고
    `UID 패키지 표 조회 실패 (pm list packages -U·dumpsys package 응답 없음) → 소켓 소유자 판단 보류, 5초 뒤 재조회` 경고 후 5초 간격으로 다시 읽는다.
    조회 실패는 `소켓 소유자 조회 실패: {err} → UID 귀속 {s}초 중지 (세션·호스트 신호로 계속)`(사유가 판단을 이미 담는 `SOCKET_TABLE_DENIED` 는
    `소켓 소유자 조회 실패: {err} ({s}초 뒤 재확인, 세션·호스트 신호로 계속)`) 후 30초 뒤 재시도, 기기 재연결 시 조회 경로 초기화.
    기기 단위 상태: `boot_id` 가 이전 조회와 다르면(값이 새로 읽히거나 사라지는 경우 포함) `UID_DEVICE_CHANGED`, 재연결(`on_device(True)`) 뒤 읽을 수 없으면
    `UID_DEVICE_UNVERIFIED` 로 이전 연결의 대기 플로우를 먼저 해제(재연결 시각 또는 이전 식별 값 확인 조회 전 등록분)하고 `Attributor.reset_device()` 로 소켓
    관측·UID 표·미확인 UID 를 비운 뒤 새 표를 적용 (`기기 식별 값(boot_id) {변경 감지 (다른 기기 연결 또는 재부팅) | 재연결 후 확인 불가} → 소켓 소유자 UID
    표·소켓 관측 초기화, 조회 대기 플로우 {n}건 해제`). 같은 `boot_id` 로 재연결하면 표 유지. 미확인 로그 `소켓 소유자 UID 미확인: 클라이언트 포트 {port}
    소유 uid {uid} (설치 패키지 표에 없음) → 대상 앱 근거 아님, 귀속 수준 유지 (근거만 기록)`. 첫 적용 로그
    `소켓 소유자 UID 귀속 적용: uid {uid} ({pkg}) 연결 일치 → 귀속 {level}`, 불일치 로그 `소켓 소유자 UID 불일치: 클라이언트 포트 {port} 소유 uid {uid} ({pkg}) →
    대상 앱 외 연결, 귀속 수준 유지 (근거만 기록)`.
  - WireGuard 앱별 터널(`traffic.transport: wireguard` + `traffic.wireguard_apps`): 클라이언트 주소 = `traffic.wireguard_peer` 이고 `client.mode` 가 없거나
    `wireguard` 인 플로우. 포함 앱이 대상 앱 하나면 `exact`, 다른 앱 포함(`shared`)·대상 앱 없음(`other`)은 근거만. `run()` 시작 로그
    `WireGuard 앱별 터널 귀속: 피어 {peer}, 포함 앱 {apps} → {대상 앱 단독, 터널 플로우 귀속 확정 | 대상 앱 외 앱 포함, 귀속 상향 없음 (근거만 기록) |
    대상 앱 {app} 미포함, 귀속 상향 없음 (근거만 기록)}`. Android 대상만 (`FlowService._configure_wireguard`: iOS 대상의 선언은 `set_wireguard(None)`, 시작
    로그 warn `iOS WireGuard 앱은 앱별 터널(Included Applications) 미지원 → traffic.wireguard_apps 미적용, 터널 플로우 귀속 상향 없음`). 소켓 소유자 조회
    대상이면(`_uid_candidate`: 소유자 근거가 없으면 수준과 무관하게 등록) 상향을 조회 결과까지 보류(`hold`)하고, 소유자 `other`·`unknown` 이면 근거만
    (`WireGuard 선언과 소켓 소유자 불일치: 터널 클라이언트 포트 {port} 소유 uid {uid} ({pkg}) → WireGuard 선언 귀속 상향 미적용 (WireGuard 앱 Included
    Applications 설정 확인)` 1회). 공유 UID(`shared`)는 선언과 모순이 아니므로 `exact`.
  - 후킹 접속 조인(`HookActivityFeed`): `network_apis_android`·`network_apis_ios` 의 `url`·`connect` 태그 evidence 를
    `FlowService.set_hook_events(fn)` 로 연결한 후킹 서비스 버퍼 조회(CLI `_build_engine` 이 `_connect_hook_feed` 로 `HookService.events` 를 연결, 0.5초),
    없으면 브리지 `hook_events()`(0.5초), 둘 다 없으면
    현재 후킹 세션의 `evidence_dir/hooks/<세션>/<스크립트>.jsonl`(바이트 오프셋 이어 읽기, `evidence_count` 줄 포함, 1초)에서 읽어 접속 대상(호스트·포트·IP)과
    `host_ts = (ts − skew_ms)/1000` 을 기록한다(병합 관측은 `last_ts` 가 늘 때마다 1건: 메모리 경로는
    폴링마다 늘어난 마지막 시각, jsonl 경로는 `evidence_count` 줄이 기록될 때(100건마다·`flush_counts` 10초마다·세션 종료)만 보여 반복 요청 일부만 조인). 플로우의 호스트·포트(서버 IP 비교는 후킹 기록·플로우 중 한쪽에
    호스트 이름이 없을 때만, 둘 다 이름이 있으면 이름 일치 필수)와 ±2초 안에서 가장 가까운 기록이
    `hook_match` 가 되고 `strong` 으로 올린다(로컬 포트가 없어 연결 단위 증명이 아님). 새 기록이 들어오면 그 시각 ±2초의 저장 플로우를 다시 귀속(최대 500건).
    소켓 소유자 근거가 `other`·`unknown` 이거나 WireGuard `other` 면 근거만 남기고, 소켓 소유자 조회 대기 중(`hold`, 소유자 근거가 생기면 해제)에는
    WireGuard·후킹 상향을 보류했다가 조회 결과·만료·대기 상한 밀려남·`stop()` 때 적용(`_drop_uid_pending`). 시작 시 `_reapply_recorded_attribution` 이 근거 키가
    있는 저장 플로우(`FlowStore.evidence_flows()`)를 `Attributor.reapply`(새 근거 없이 기록된 근거만으로 재계산)로 다시 계산해 강제 종료로 남은 보류 상향을 복구.
    적용 로그 `후킹 접속 조인 귀속 적용: {script} {target} (±{w}초) → 귀속 높음`.
  - 늦은 상향(`FlowStore.upgrade_attribution`)은 jsonl 을 다시 기록하고, `min_attribution` 을 새로 넘어선 플로우는 아래 엔진 트리거 표를 다시 탄다.
  - 상태(`status()["attribution_sources"]`): `uid_lookup{state(off|unsupported|idle|active|failed), access(shell|adb-root|su|null), pending, applied, error}`,
    `wireguard{state(active|unsupported|off), peer, apps, applied}`, `hook_join{source(memory|evidence|none), records, applied, window_s}`.
  - 공개 이름(P13 귀속·신뢰 저장소 수정, 추가): `Attributor.reapply`, `Attributor.reset_device`, `Attributor.mark_unmapped`, `Attributor.unmapped_uids`,
    `Attributor.set_packages(uid_map, *, replace=False)`, `Attributor.attribute(..., hold=)`·`upgrade(..., hold=)`(이전 `hold_hook=`), `attribution.is_app_uid`,
    `PER_USER_RANGE`, `APP_ID_FIRST`, `APP_ID_LAST`, `FlowService.set_hook_events`, `FlowService(..., hook_events=)`, `FlowStore.evidence_flows`,
    `service.UID_UNKNOWN_LOG`, `UID_DEVICE_RESET_LOG`, `UID_DEVICE_CHANGED`, `UID_DEVICE_UNVERIFIED`, `UID_PACKAGES_MAX_AGE_S`, `WG_IOS_LOG`, `WG_CONTRADICTED_LOG`,
    `deviceproxy.BOOT_ID_PATH`, `deviceproxy.parse_boot_id`, `DemoAdb(..., boot_id=)`, `cli._connect_hook_feed`, `deviceproxy_ios.OutputLimitExceeded`,
    `TRUST_STORE_PARSE_ERROR`, `MAX_TSET_DEPTH`, `MAX_TSET_NODES`, `CONSTRAINT_DEPTH_NOTE`.
  - 실기기 미검증 (설계·데모·가짜 adb 로만 확인, 목록은 README 13절 `한계와 위험`): 셸 권한의 `/proc/net/tcp`·`tcp6`·`/proc/sys/kernel/random/boot_id`
    읽기와 `adb root`·`su -c` 동작(Magisk 승인 대화상자 지연 포함), `pm list packages -U` 형식·Android 8 미만 `dumpsys package` 경로·다중 사용자·업무 프로필
    uid, 소켓 표 조회(1초)·패키지 표 재조회 비용과 adb 지연, Wi-Fi NAT·에뮬레이터(10.0.2.2)·테더링의 클라이언트 소스 포트·주소 보존, WireGuard 모드의
    실제 앱 클라이언트 주소·sockname·터널 소켓 행과 iOS WireGuard 앱의 앱별 터널 미지원, 후킹 `url`·`connect` 시각과 플로우 시작 시각 차이(±2초 창)·
    `skew_ms` 정확도·`network_apis_android`·`network_apis_ios` 의 실제 인자 모양·버퍼 폴링(0.5초) 비용, `dumpsys activity` 형식.
- 시각 보정: 후킹 이벤트는 기기 시각, 플로우는 프록시 호스트 시각이다. `CaptureSession.skew_ms` 는 후킹 서비스(부착 시) 또는 `adb shell date +%s`(`android_proxy_status`)
  에서 오며 후킹 시각은 `host_ts = ts − skew_ms` 로 바꾼 뒤 모든 창(전면 앱 ±2초, 우회 구간, 세션 경계)과 비교한다. 2초를 넘으면 `기기·호스트 시각 차이
  {s}초 → 귀속 창 보정 적용` 을 1회 남긴다. 우회 구간(`bypass_intervals()`)은 서버 시각으로 기록한다.
- 자동 세션: `traffic.auto_session`(기본 true)이면 `run()` 시점에 활성 세션이 없을 때 `자동 시작` 세션(`auto: true`, `ca_trust: unknown`)을 연다. 꺼져 있고
  세션 없이 플로우가 들어오면 `session = None`, 귀속은 최대 `weak`, `stats.warning` 이 켜지고 서비스 로그를 5분마다 1회 남긴다.
- 엔진 트리거(수집 배치마다, 귀속된 플로우만, 항목별 5초 디바운스, 브리지 `flow_specs()` 에 있는 `(항목, 스펙)` 만):

| 수집 시 태그 | 항목 → 스펙 |
|---|---|
| `cleartext`, `ws_cleartext` | NETWORK-03, NETWORK-01, NETWORK-02 `flow.cleartext` |
| 1차/1차(정적) 호스트의 `handshake_failed` 또는 `decrypted` | NETWORK-04, NETWORK-05, NETWORK-06 `flow.pinning` |
| `token_in_url`, `jwt_alg_none`, `jwt_no_exp`, `basic_auth`, `cookie_insecure`, `cookie_nohttponly`, `cookie_nosamesite`, `no_store_missing` | AUTH-02, AUTH-08 `flow.session` |
| `marker`, `pii` | PRIVACY-09, PRIVACY-04, RESILIENCE-14 `flow.sensitive` |
| `tls_legacy`, `weak_cipher` | NETWORK-03 `flow.tls` |
| `version_check` | CODE-04 `flow.update` |
| 세션의 새 호스트, `tracker`, `consent_before` | PRIVACY-07, PRIVACY-10, PRIVACY-14, CODE-09 `flow.hosts` |

  `flows session stop`(REST·CLI)과 엔진 종료는 `flow.*` 스펙이 있는 모든 항목을 `by="flow-end"` 로 다시 평가한다. 세션 동작 `session_action(action, **fields)`:
  `start|stop|update|mark|resume`(알 수 없는 action 400, 없는 세션 404 `알 수 없는 캡처 세션: {id}`), `ca_trust` 는 `system|user|none|unknown` 만 받고 `auto`
  는 CLI 가 `xraygun ca check` 로 해석한다(서비스 직접 요청은 400 `ca_trust auto 는 CLI 가 xraygun ca check 결과로 해석 → system|user|none|unknown 지정`).
  세션 시작 시 후킹 상태의 `hook_session_id`·`skew_ms` 와 적용 중인 우회 스크립트를 복사한다.

### 13.13 `flow.*` 플러그인 의미론 (`xraygun/checks/flow.py`, 호스트 측, 플랫폼 양쪽)

- 전제(`_get_flows`): `ctx.traffic is None` → skip `트래픽 수집 비활성(traffic.enabled: false) → 트래픽 점검 미수행`; 이번 서버 수명에서 플로우를 한 건도
  받지 않았고 점검자 세션도 시작되지 않았으면 가동 시간과 무관하게 skip `트래픽 수집 대기 중 → 플로우 수신 후 재평가`(트래픽 활성화만으로 항목이 확인필요로
  바뀌지 않게 함). 이어 세션을 고르고(`session` 파라미터 `current`(기본, 활성 세션 또는 최근 종료 세션) | `latest` | `all` | `unsessioned` | `cap-…`; 없는 id 는
  `알 수 없는 캡처 세션: {id} → xraygun flows session status 로 세션 id 확인`) `svc.snapshot_for(session, min_score, include_os_noise)` 로 귀속 플로우를 얻는다.
  선택 세션의 귀속 플로우가 0건이면 review `세션 {id} 귀속 플로우 0건 → 기기 프록시 설정(xraygun proxy status)·프록시 도달성(xraygun proxy probe)·mitmdump 애드온
  실행 여부 확인`(기준 미만 플로우가 있으면 `귀속 불확실 {n}건 제외` 병기).
- 공통 파라미터: `session`, `first_party_hosts`, `ignore_hosts`, `min_attribution`(기본 `traffic.min_attribution`), `include_os_noise`(false), `keep`(30, 1–200),
  `evidence_only`(false). 주기 스펙(`interval` 20–30, `timeout` 60)이며 실행마다 선택 세션 전체를 다시 평가한다. `ctx.state` 는 `since`, `seen`(신규 표시),
  `last_ts`. 증적 줄 `[{hh:mm:ss}] {kind_ko} {METHOD} {scheme}://{host}:{port}{path} → {status|error} | {detail} (귀속={level}, 출처={tool}, 세션={id})` 최신순 +
  집계 줄 + `증적 파일: flows/flows.jsonl`. `data` = 건수·`flow_ids`(≤ 20, 대시보드 `트래픽` 절)·`session`·`files: ["flows/flows.jsonl"]`(`flow.pinning` 은
  `pinning_by_session`·`pinning_trust` 추가). `pending` 초기화는 `ctx.state` 와 서비스의 대기 트리거만 비우고 저장소는 유지한다.

| 플러그인 | 항목 | 판정 규칙 (요약) | 추가 파라미터 |
|---|---|---|---|
| `flow.cleartext` | NETWORK-03(판정), NETWORK-01/02(증적) | 앱 귀속 평문(`http://`, `ws://`, 비TLS TCP) → fail `앱 귀속 평문 트래픽 {n}건(…) → 동일 네트워크 공격자가 요청·응답 도청·변조`; 귀속 낮음 → review; 허용 목록 호스트만 → review; OCSP·CRL·인증서 배포 요청(`is_pki_host` 호스트, `PKI_CONTENT_TYPES` 콘텐츠, `.crl/.p7c/.p7b` 경로)은 판정 제외 + 증적 `PKI 배포 평문 요청 {n}건 판정 제외 (OCSP·CRL·인증서 배포: 설계상 HTTP, 응답은 서명 검증; 호스트 …)`, `counts.pki`(SEM-15); 전부 TLS → pass | `include_websocket`(true), `include_non_http`(true), `allow_hosts_cleartext` |
| `flow.tls` | NETWORK-03 | `require_lowered`(true)면 `select_session(tls_floor_lowered=True)` 세션 기준(TLS 하한 단계가 끝나도 판정 유지). 하향 세션 없음 → review `… mitmdump --set tls_version_client_min=TLS1 적용 후 재점검 (xraygun proxy addon-path --phase tls-floor)`; 클라이언트 구간 TLS1.0/1.1 → fail; 서버 구간 레거시 TLS 는 별도 줄(앱 판정과 분리); 취약 암호군 → review; 하향 상태에서도 전부 TLS1.2 이상 → pass; 협상 정보 0건 → review | `min_version`(TLSv1.2), `weak_ciphers`(정규식, 기본 `RC4\|3DES\|DES\|NULL\|EXPORT\|MD5\|anon`), `require_lowered` |
| `flow.pinning` | NETWORK-04/05/06 | 아래 행렬 | `ca_trust`(`auto` 기본 = 항목의 단계 \| `system` \| `user` \| `none`), `require_ca_trust_known`(true), `treat_third_party`(`ignore` \| `evidence`), `pin_failure_patterns` |
| `flow.sensitive` | PRIVACY-09(판정), PRIVACY-04·RESILIENCE-14(증적) | 입력 마커가 평문·URL 쿼리로 전송 → fail; `fail_on_third_party` 면 제3자 호스트로 마커 전송 → fail; 개인정보·자격증명 패턴 전송 → review(스토어 데이터 안전 선언 대조, 바이너리 추출만이면 review 상한); 마커 설정 후 미검출 → pass `… → 전송 데이터 노출 없음(기능 범위 확인)`; 마커 미설정 → review `입력 마커 미설정(traffic.pii_markers), … → 점검자 입력값의 전송 추적 불가, 마커 설정 후 재평가`(`SENS_NO_MARKERS`, SEM-14) | `patterns`, `pii_markers`(기본 `traffic.pii_markers`), `fail_on_third_party`(false), `scan_responses`(true), `scan_binary`(기본 `traffic.scan_binary`) |
| `flow.session` | AUTH-02(판정), AUTH-08(review) | URL 쿼리 토큰 → fail; JWT `alg=none`·서명 없는 토큰 수락 → fail; Basic 인증, 세션 쿠키 Secure/HttpOnly 누락·SameSite 미지정, JWT `exp` 부재·수명 초과, 인증 응답 `Cache-Control: no-store` 부재 → review; AUTH-08 은 로그아웃 이후 같은 토큰 2xx → review; 이상 없음 → pass | `token_params`(기본 `TOKEN_PARAM_RX`), `jwt_max_age_hours`(24), `logout_paths`, `cookie_names` |
| `flow.hosts` | PRIVACY-10 iOS(판정), PRIVACY-07/14(review), CODE-09(증적) | 추적 도메인 접속이 `NSPrivacyTrackingDomains` 에 미선언 → fail(추적 목록이 있을 때); 호스트 분류 요약 → review; 동의 마커 이전 분석·광고 호스트 접속 → review; 전부 선언(또는 접속 없음) → pass | `tracker_list`(기본 `traffic.tracker_list`), `declared_domains`(기본 `ios.privacy_manifest` 결과), `consent_marker` |
| `flow.update` | CODE-04 | 요청 버전 필드(`VERSION_FIELD_PATTERN`, 키 토큰 완전 일치) 또는 버전·설정 경로(`VERSION_PATH_PATTERN` 강, `CONFIG_PATH_PATTERN` 약)와 함께 업데이트 응답 필드(`UPDATE_RESPONSE_PATTERN`) 관측(또는 `version_check` 태그·iTunes lookup) → pass 증적 `… → 업데이트 확인 통신 존재, 강제성은 응답 변조 후 재진입으로 확정`; 버전·설정 경로에 요청 필드만 → review `버전 확인 요청 후보 {n}건(…) → 버전 비교 응답 미관측, 강제 업데이트 응답 필드(response_fields) 확인 후 재평가`(일반 자원 경로의 요청 필드는 집계 제외; `counts.version_candidates`, B74); 미관측 → `absent_status`(review, 세션이 짧으면 세션 지속 후 재평가) | `version_fields`, `response_fields`(정규식), `absent_status`(review), `min_session_seconds`(120) |

- 항목별 세션 선택(피닝 사다리): `REQUIRED_TRUST = {"NETWORK-04": "none", "NETWORK-05": "user", "NETWORK-06": "system"}`. `ca_trust: auto` 면
  `select_session(ca_trust=REQUIRED_TRUST[item], exclude_tweaks=("ssl-kill-switch", "trust-user-certs-module"))`(가장 최근 일치 세션, 활성 또는 종료), 명시
  `ca_trust`·`session` 이 우선한다. 결과가 스펙 이름으로 저장되므로 단계마다 세션을 따로 두면 다음 단계로 넘어가도 이전 항목의 판정이 유지된다. 일치 세션이 없으면
  하위 단계 세션의 결함에서 파생한 판정(`none` 세션의 1차 도메인 복호화 → NETWORK-05/06 fail `(상위 결함에 의한 파생)`, `user` 세션 → NETWORK-06)을 적용하고, 그것도
  없으면 review `ca_trust={단계} 캡처 세션 없음 → xraygun flows session start --ca-trust {단계} 후 앱 기능 수행`; 기기 전역 신뢰 변경 세션만 있으면 review. 모든 요약은
  `(세션 {id})` 로 끝나고 `data.pinning_by_session = {세션: {호스트: 결과}}` 가 단계별 결과를 보존한다(리포트 `피닝 평가` 줄의 근거).
- 1차 도메인별 행렬(제3자 호스트는 증적만): A 복호화된 HTTPS 플로우만 → `system` NETWORK-06 fail(피닝 미구현), `user` NETWORK-05 fail(사용자 설치 CA 신뢰, NETWORK-06
  파생 fail), `none` NETWORK-04 fail(서버 인증서 검증 우회, NETWORK-05/06 파생 fail); B 핸드셰이크 실패만 → NETWORK-06 pass(피닝 적용, `connection closed early`
  만이면 review 비프록시 스택 확인), NETWORK-05 pass(시스템 앵커만 신뢰)·NETWORK-06 review, NETWORK-04 pass(인증서 검증 정상)·상위 review; C 혼재 → review; D 미관측·
  귀속 낮음·피닝 우회 적용 중 수집·프록시 미도달(`proxy_reachable: false`)·신뢰 단계 `unknown`(`require_ca_trust_known`)·QUIC/비프록시 스택 의심 → review(사유별
  문구). 호스트 간 `fail > review > pass`, 1차 도메인이 정해지지 않으면 review `1차 도메인 미지정 → traffic.first_party_hosts 또는 target.api_hosts 설정 필요`.
- 우회 보류(D1): 이름이 `bypass_pinning_*`, `*unpinning*`, `*pinning*`, `*ssl*`(대소문자 무시 fnmatch, `PIN_BYPASS_GLOBS`)과 일치하거나 머리말 `items` 가
  NETWORK-04/05/06 을 지목하는 technique 스크립트가 적용 중이면 `flow.pinning` 은 review(판정 보류)이고, 그런 스크립트가 적용된 구간(플로우의 `bypass_active`)이나
  `tweaks` 에 `ssl-kill-switch`/`trust-user-certs-module` 이 있는 세션에서 수집한 복호화 플로우는 A 열 근거에서 제외한다(`flow.sensitive`·`flow.session` 분석에는 사용).

### 13.14 REST·WS·클라이언트 추가 (`xraygun/server.py`, `xraygun/client.py`)

| 메서드·경로 | 가드 | 요청 | 응답·오류 |
|---|---|---|---|
| `GET /api/hooks` | – | – | `status()` + `scripts` |
| `GET /api/hooks/scripts` | – | – | 스크립트 카탈로그 (`scripts()`) |
| `GET /api/hooks/events?script=&item=&kind=&since=&limit=200` | – | – | `{"events": [HookEvent…], "last_seq"}` (limit ≤ 1000). `since=0`(기본): 최신 `limit` 건을 오름차순으로(`last_seq` = 최신 seq; `buffers.last_seq` 에서 4배씩 넓히는 창 조회, 링 전체 복사 없음); `since>0`: 그 seq 뒤의 증분. `item=`: 그 항목을 지목한 이벤트 + 항목에 연결된 스크립트(`hook_scripts_for_item`: 머리말 `items`, 스펙 `scripts`/`script` 의 `resolve_scripts` 결과, 최근 `hook.*` 결과의 `data.scripts`)의 항목 미지정 이벤트 |
| `GET /api/hooks/scripts/{name:path}/source` | – | – | 원문(조립 전) `text/plain; charset=utf-8` + `Content-Disposition: attachment; filename="{name}.js"`; 404 `알 수 없는 스크립트: {name}`; 다른 플랫폼 전용 내장 스크립트는 409 `플랫폼 불일치: {name} ({platform} 전용, 대상 {target})`(`builtin_platform_mismatch`, `hooks load` 와 같은 문구). `{name:path}` 는 이름 또는 프로젝트 상대 경로(`custom/sub.js`; `script_ref_checked`: 절대 경로·드라이브·`..`·빈 구간·NUL 은 400, 경로 참조는 카탈로그 항목의 경로 접미로만 대응하며 다른 파일은 읽지 않음) |
| `POST /api/hooks/attach` · `/restart` | Origin | `{"mode": "attach"\|"spawn"\|null}` | `status()`; 409 `이미 부착된 세션 → 분리 후 재시도`(attach), 409 `전환 진행 중 → 완료 후 재요청`; 서버 종료 중에는 모든 명령이 409 `후킹 서비스 종료 중 → 서버 재시작 후 재요청` |
| `POST /api/hooks/detach` · `/probe` | Origin | – | `status()` (probe 는 플랫폼 프로브 스크립트를 즉시 적용, 미부착이면 409 `후킹 세션 미부착 → 부착 후 재요청`) |
| `POST /api/hooks/import` | Origin | `{"session": "hk-…"}` | `status()`; 404 `복원할 후킹 세션 없음: {id}`; 409 `패키지 불일치: {pkg} ≠ {target}` |
| `POST /api/hooks/scripts/{name:path}/load` · `/unload` · `/post` | Origin | load `{"params": {...}}`, post `{"message": {...}}` | 스크립트 상태 (`post` 는 `{"ok": true}`, 점검자 → 스크립트 `recv`); `{name:path}` 규칙은 `source` 와 같음; 404; 409 공유 훅 대상 규칙; 422 `{"detail": "훅 스크립트 검증 실패", "issues": [...]}` |
| `POST /api/flows` | 수집 가드 | `xraygun.flow/1` 이벤트 1건 또는 `{"schema": "xraygun.flow/1", "events": [...]}` | `{"ok": true, "accepted", "rejected": [{index, reason}], "session"}` (1건 이상 수락 200, 0건 400 `수락된 플로우 이벤트 없음 → rejected 사유 확인`) |
| `GET /api/flows?session=&host=&kind=&scheme=&status=&tag=&attr_min=&since=&until=&q=&limit=200&offset=0` | – | – | `{"total", "flows": [flow_summary…]}` (limit ≤ 500) |
| `GET /api/flows/{id}?body=preview\|full` | – | – | `Flow` 사전 (`full` 은 디스크의 마스킹 전체 본문을 `request/response.body.text` 에); 404 `알 수 없는 플로우: {id}` |
| `GET /api/flows/stats?session=` · `/hosts?session=` · `/sessions` | – | – | `stats()` · 호스트 인벤토리 행 `{host, class, count, decrypted, tls_failed, cleartext, sensitive, first_ts, last_ts}` · `{"active", "sessions"}` |
| `POST /api/flows/session` | Origin | `{"action": "start"\|"stop"\|"update"\|"mark"\|"resume", "id", "name", "ca_trust", "tls_floor_lowered", "transport", "tweaks", "notes", "marker": {kind, label, ts}, "retag"}` | `CaptureSession`(`update` 의 `retag: true` 는 CA 신뢰 변경 시 다른 신뢰 상태로 수락된 플로우도 새 값으로 재지정); 409 `진행 중인 캡처 세션 {id} → 먼저 종료`; 404 `알 수 없는 캡처 세션: {id}`; 400 `알 수 없는 action: {action}`; `resume` 에 `id` 가 없으면 400 `FlowService.resume_hint()` 문구(`resume 은 id 필요 → xraygun flows session resume {최근 종료 세션 id} (종료 세션: {최대 3개})`, 종료 세션이 없으면 `resume 은 id 필요, 종료된 캡처 세션 없음 → xraygun flows session status 로 확인`) |
| `POST /api/flows/import` | Origin | `{"path", "kind", "session", "responses", "force"}` | `ImportReport`(`force: true` 는 이미 가져온(sha256 동일) 파일 재가져오기); 400 경로 범위·`알 수 없는 형식: {path}`·`형식 불일치: --kind … → …`(명시한 `kind` 가 판별 결과와 다를 때, 중복 판정보다 먼저); 404 `가져오기 파일 없음: {path}` |
| `POST /api/items/{item_id}/pins` | Origin | `{"action": "pin"\|"unpin", "kind": "flow"\|"hook", "ref", "note"}` | 항목 페이로드(`item` 이벤트 발행); 404 `알 수 없는 증적 참조: {ref}`; 400 `지정 증적 상한 초과 (50건)` |

- Host 가드(`HostGuardMiddleware`, 보안 헤더 미들웨어 안쪽, HTTP·WS 공통, DNS 재바인딩 차단): `Host` 헤더 없음(HTTP/1.0 비브라우저 요청)·IP 리터럴·`localhost`/`*.localhost`·
  `create_app(allowed_hosts=…)` 의 이름·`make_uvicorn_server` 가 `app.state.allowed_hosts` 에 더하는 바인드 이름(`bind_host_names(host)`: DNS 바인드 이름, 루프백 외 바인드면
  장비 호스트명)만 허용하고 그 밖은 400 `HOST_REJECTED_DETAIL`(`허용되지 않은 Host 헤더 → DNS 재바인딩 차단, IP 주소·localhost·서버 바인드 이름으로 접속 (그 밖의 이름은
  create_app(allowed_hosts) 등록)`), WS 는 accept 전 close(1008). TestClient 기반 시험은 `allowed_hosts=("testserver",)` 를 넘긴다.
- 서비스가 없으면 `/api/hooks*` 는 404 `후킹 서비스 비활성 (hooks.enabled: false)`, `/api/flows*` 는 404 `트래픽 분석 비활성 (traffic.enabled: false)`.
  `HookCommandError(status_code, detail, issues)` 와 플로우 서비스 예외(`SessionConflict` 409, `SessionNotFound` 404, `SessionRequestError` 400, `ImportFileError`)는
  같은 상태 코드의 `detail` 로 바뀐다(`ImportFileError` 는 파일 없음 404, 형식·크기·엔티티·범위 400). `GET /api/report.md` 는 `report.enrich_snapshot(snapshot, traffic=<트래픽 서비스>)`(캡처 세션 목록·호스트 행·가져오기 기록·
  우회 구간 보강)으로 렌더링하며 `InProcessClient.report()` 도 같다.
- 요청 검증 실패(pydantic `RequestValidationError`)는 422 `{"detail": "요청 인자 형식 오류: query limit → 정수 필요", "issues": [{loc, type, message}]}` 로 통일한다
  (`validation_error_detail`: `필수 필드 누락: …`, `본문 JSON 해석 실패`, 알 수 없는 유형은 `요청 인자 오류: {위치} → {pydantic 메시지}`, 4건 이상은 `외 N건`).
- 수집 가드 `require_ingest_auth`(`POST /api/flows` 전용): (1) `Origin` 이 있으면 동일 출처, (2) 피어가 루프백(`127.0.0.1`, `::1`)이 아니면 `traffic.allow_remote_ingest`
  가 필요(403 `루프백 외 피어의 플로우 수신 거부 (traffic.allow_remote_ingest)`), (3) `ingest_token` 이 있으면 `Authorization: Bearer` 를 `hmac.compare_digest` 로
  비교(401 `플로우 수신 토큰 불일치 (traffic.ingest_token)`), (4) 읽기 전에 `Content-Length` 필수(411 `Content-Length 필요 (청크 전송 미지원)`), 선언 또는 실제 본문
  8 MiB(`INGEST_MAX_BODY`) 초과·500건(`INGEST_MAX_EVENTS`) 초과 413 `요청 본문 상한 초과 (8 MiB / 500건) → xraygun_batch_size 축소`, (5) `Content-Encoding: gzip|deflate`
  는 32 MiB(`INGEST_MAX_DECOMPRESSED`)까지 해제(413 `압축 해제 상한 초과 (32 MiB)`), (6) JSON·`schema` 검사(400 `알 수 없는 플로우 스키마: {schema}`), (7) 대기열 포화
  429. 서버 기본 바인드는 127.0.0.1 이다. 루프백 판정은 피어 주소만 보므로 서버 포트를 점검 대상 기기로 `adb reverse` 하면 기기의 모든 앱이 루프백 피어(`Origin` 없음)로
  보여 이 가드와 토큰 없는 상태 변경 API 에 그대로 도달한다. 원격 수집은 mitmdump 호스트(운영자 관리)에서 연 `ssh -L 8765:127.0.0.1:8765` 터널만 안내하고 서버 포트의
  `adb reverse` 는 금지 구성으로 문서화한다(`adb reverse` 는 프록시 리스너 포트 전용).
- 증적 제공: `GET /evidence/{path}` 는 `resolve_evidence_path` 를 유지하고 `evidence_media_type(path) -> (media_type, inline)` 으로 이미지(`.png .jpg .jpeg .gif
  .webp`)는 인라인, 텍스트(`.txt .log .jsonl .json .md .csv`)는 `text/plain; charset=utf-8`, 그 외(HTML·JS·SVG·XML·PDF·확장자 없음)는 `application/octet-stream` +
  `Content-Disposition: attachment` 로 보낸다. 모든 증적·스크립트 원문 응답에 `X-Content-Type-Options: nosniff`. 앱이 만든 파일이나 점검자 스크립트가 같은 출처
  스크립트가 되지 않게 하는 정책이다. 본문은 `open_evidence_snapshot` 이 파일을 열고 fstat 1회로 고정한 크기까지만: `EVIDENCE_MEMORY_MAX`(8 MiB) 이하는 그 크기만큼
  읽은 메모리 사본, 더 크면 `BoundedFileResponse` 가 열린 파일에서 그 크기까지 `EVIDENCE_STREAM_CHUNK`(256 KiB) 단위로 전송 → 기록 중인 후킹 jsonl 이 전송 중
  늘어도 `Content-Length` 와 본문이 일치(stat 뒤 파일 끝까지 읽던 `FileResponse` 는 `Response content longer than Content-Length` 로 연결이 끊김). 원자적 교체
  (`os.replace`)는 이미 연 파일에 영향 없음, 전송 중 제자리 절단은 짧은 본문을 완전한 응답처럼 끝내지 않고 연결 중단(`EVIDENCE_SHRUNK_ERROR`, xraygun 기록기는
  덧붙이기·원자적 교체만 사용). 연 뒤 사라진 파일은 404, Range 요청은 미지원(항상 200 전체 사본).
- WS 이벤트(`/ws` 그대로 전달, 기존 소비자는 모르는 종류를 무시): `{"type": "hook", "ts", "hook": status()}`(상태 전이·스크립트 변화마다, 부착 중 10초마다),
  `{"type": "hook_events", "ts", "events": [HookEvent…]}`(250 ms 배치, 100건 이하, 초과분은 `{"kind": "summary", "dropped": n}`), `{"type": "flows", "ts", "added":
  [flow_summary…](≤ 50), "stats": {flows, hosts, tls_failed, cleartext, sensitive, active_session, last_ts, unsessioned, warning}}`(500 ms 병합, 플로우마다 발행하지
  않음), `log.category` ∈ `hook | flow | device`, 수동 증적 변경 뒤 `item`. `snapshot` 의 `hooks`·`traffic`(전체 `status()`), `GET /api/device` 응답의 `engine` 객체 안 `hooks`·`traffic`(요약: 후킹 `{enabled, state, state_ko, pid, scripts, events, device_reachable}`, 트래픽 `{enabled, flows, sessions, active_session, tls_failed, cleartext}`).
- 클라이언트(`WsClient`·`InProcessClient` 같은 이름·기본값): `hooks()`, `hook_action(action, name=None, body=None)`(`attach|detach|restart|import|probe|load|unload|post`),
  `hook_events(script=None, item=None, since=0, limit=200)`, `flows(**filters)`, `flow(flow_id, body="preview")`, `flow_stats(session=None)`,
  `flows_import(path, kind=None, session=None, responses=None)`, `flow_session(action, **fields)`, `pin_evidence(item_id, kind, ref, note=None, action="pin")`.

### 13.15 mitmproxy 애드온과 기기 도우미

- `xraygun/proxy_addon.py`(표준 라이브러리와 mitmproxy 만 사용, xraygun 을 import 하지 않음; `mitmdump -s`): 클래스 `XraygunForwarder`, `addons = [XraygunForwarder()]`.
  옵션 `xraygun_url`(`http://127.0.0.1:8765/api/flows`), `xraygun_token`(비우면 환경 변수 `XRAYGUN_INGEST_TOKEN`; `token_problem` 이 줄바꿈·제어 문자·
  U+00FF 초과 문자를 `SettingsError` 로 거부(값 미기록), 환경 변수 값이 그러면 `running` 경고 후 배치를 `REQUEST_BUILD_FAILED`(-1, `전송 요청 작성 실패(…) →
  수집 주소·토큰 형식 확인`)로 실패 계수하고 `_send` 의 요청 작성 `ValueError` 도 예외 이름만 기록해 같은 경로, 전송 스레드 유지), `xraygun_session`(`auto`), `xraygun_body_limit`(262144),
  `xraygun_mask_headers`(true), `xraygun_mask_mode`(`full`\|`partial`), `xraygun_batch_size`(20, 1–500), `xraygun_batch_ms`(200), `xraygun_queue`(10000),
  `xraygun_events`(`response,error,websocket_message,tls_failed_client,tls_established_client,tcp_end,tcp_error`), `xraygun_insecure_env_proxy`(false). 후크
  `response`·`error`(HTTP 플로우당 하나), `websocket_message`, `tls_failed_client`(SNI + 오류 문구 = 피닝·CA 미신뢰 증적), `tls_established_client`(클라이언트 연결당
  1회), `tcp_end`·`tcp_error`, `running`, `done`(10초 안 잔여 전송).
  이벤트의 `client` 객체는 `ip`·`port`(peername, 귀속 조인 키)·`mode`(프록시 모드 종류 `regular`·`wireguard`·`reverse` 등, `proxy_mode` 가 있을 때)를 싣고, 두 필드가 없는
  이전 애드온·다른 수집기 이벤트도 그대로 받는다. `--selftest` 의 `(6b)` 사례가 정규 모드·WireGuard 모드 클라이언트의 두 필드를 확인한다.
  원문에서 JWT 정보·토큰 쿼리 키를 `derived` 블록으로 먼저 추출한 뒤 헤더·URL·본문 자격증명 값을
  가리고(개인정보 패턴·마커 판정은 서버 몫), 배치 `{"schema": "xraygun.flow/1", "events"}` 를 8 KiB 초과 시 gzip, 항상 `Content-Length`, `User-Agent:
  xraygun-mitm-forwarder/<mitmproxy 버전>` 으로 보낸다. 413·429 는 배치 절반 분할, 그 밖의 서버 오류는 배치당 3회 시도(`ATTEMPTS`), 연결 실패(status None)는 실패로
  세지 않고 보존 대기열(`xraygun_queue` 건·`QUEUE_BYTES_CAP` 128 MiB, 전송 큐와 합산)에 두었다가 `RETRY_BACKOFF_S` 1→2→5→10→30초로 재시도한다(중단 중에는 배치당
  1회 시도, 새 배치 도착 시 마지막 시도 `RETRY_MIN_GAP_S` 2초 뒤 즉시 재시도, 재연결 시 순서대로 전송, 상한 초과분만 폐기, `held` 계수; 경고 `수집 서버 연결 실패(…) →
  대기열 보존 N건, 재연결 시 전송 …`, `수집 서버 미연결 지속 → 대기열 보존 N건 …`; RD-02). 큐 포화는 폐기 후 집계, 프록시 데이터 경로는 전송을 기다리지
  않는다. 종료 시 보존 이벤트를 마지막으로 재전송(`DRAIN_S` 10초 안)한 뒤 stderr 에 전송·실패·폐기·서버 거부 건수와 남은 `미전송 N건 (수집 서버 미연결 또는 종료 대기
  10초 초과 → mitmdump -w 저장 파일을 xraygun flows import 로 가져오기)`. `python -m xraygun.proxy_addon --selftest` 는 mitmproxy 설치 환경에서 `taddons` 시험을 돈다.
  `xraygun proxy addon-path` 는 절대 경로와 프로젝트 설정을 반영한 명령줄(리스너 주소·포트, `--phase tls-floor` 의 `--set tls_version_client_min=TLS1`)을
  출력하며 토큰은 명령줄에 싣지 않는다(`--set xraygun_token=` 미출력: 셸이 변수를 펼쳐 프로세스 목록에 남으므로 `INGEST_TOKEN_NOTES` 로 환경 변수
  `XRAYGUN_INGEST_TOKEN` 설정 방법(export·cmd `set`·PowerShell `$env:`)을 안내).
- `contrib/caido-xraygun-forwarder/`(Caido 백엔드 플러그인, 패키지 id `xraygun-forwarder`, 진입점 `backend/index.js`, runtime `javascript`): `init(sdk)` 가
  `sdk.events.onInterceptResponse` 로 요청·응답 쌍마다 `response` 이벤트 1건을 만든다. `CaidoBridge.onResponse` → `snapshotFromCaido`(Caido `Request`·`Response`
  접근자 → 애드온 스냅숏: 원시 메시지 머리의 시작 줄·헤더 쌍(순서·중복 유지, 본문 4 MiB 초과 시 `getHeaders()`), `getBody().toRaw()`, `getCreatedAt()`,
  `getCode()`, `getRoundtripTime()` → `metadata`) → `buildEvent`(애드온 `build_event` 와 같은 필드·마스킹, `source = {"tool": "caido", "version": <Caido 버전>}`,
  `flow_id = caido-<무작위 접두>-<Caido 요청 id>`, 프로젝트 변경 시 접두 교체) → `Forwarder.submit`. 설정은 Caido 환경 변수 `XRAYGUN_URL`·`XRAYGUN_INGEST_TOKEN`·
  `XRAYGUN_SESSION`·`XRAYGUN_BODY_LIMIT`·`XRAYGUN_MASK_HEADERS`·`XRAYGUN_MASK_MODE`·`XRAYGUN_BATCH_SIZE`·`XRAYGUN_BATCH_MS`·`XRAYGUN_QUEUE`(애드온 옵션과 같은 범위)·
  `XRAYGUN_LISTENER`(`client.sockname`)·`XRAYGUN_IN_SCOPE_ONLY`(`sdk.requests.inScope`)를 5초마다 다시 읽고(`SETTINGS_REFRESH_MS`), 오류 값은
  `설정 오류: <변수> 값 "<값>" → <필요 형식> → 이전 설정 유지`. `XRAYGUN_INGEST_TOKEN` 은 앞뒤 공백 제거 뒤 줄바꿈·제어 문자·U+00FF 초과 문자를 거부하고
  값 대신 `N자, M번째 문자 U+XXXX` 만 기록. 전송은 `caido:http` 의 `fetch(new Request(url, {method: "POST", headers, body: Blob}))`:
  gzip 없음(런타임에 압축 모듈 없음, `POST_SOFT_LIMIT` 7 MiB 초과 배치는 절반 분할·단일 이벤트는 본문 텍스트 생략), 항상 `Content-Length`(런타임이 거부하면 1회
  경고 후 헤더 없이 재전송), `Authorization: Bearer`, `User-Agent: xraygun-caido-forwarder/<플러그인 버전>`, 재시도·413/429 분할·연결 실패 보존(1→2→5→10→30초,
  `XRAYGUN_QUEUE` 건·128 MiB)은 애드온과 같다. gzip·deflate 본문은 내장 inflate 로 출력 상한(본문 상한 + 4 KiB) 안에서만 해제(br·zstd 는 `decoded: false`),
  charset 은 애드온 `_decode_text` 와 같은 Python 3.13 코덱 해석(생성 자료 `src/pycodecs.js`: `codecs.lookup` 이름 정규화·별칭, UTF-8·UTF-8-SIG·UTF-16·UTF-32
  계열, 1바이트 표 코덱 73종, euc_kr(KS X 1001 + 조합 순서열)·cp949(UHC), 대체 문자 개수 포함; 해석 예외 코덱 9종(base64·idna 등)은 UTF-8, 알 수 없는 이름은
  BOM 판정; 미이식 코덱 28종은 원문 그대로 해석되는 ASCII 본문만 텍스트, 그 밖에는 본문 전체 `<masked:N>`(상한보다 길면 빈 문자열)),
  SHA-256 은 런타임 `crypto` 모듈(없으면 내장 구현). User-Agent 접두나 수집 주소로 가는 요청은 전달하지 않는다(순환 방지). TLS 실패·WebSocket·TCP·`error`
  이벤트는 Caido SDK 에 없어 보내지 않는다. `client`·`server` 사전은 애드온 `_conn` 과 같은 키·순서(`client.port: null`, 프록시 모드 전용 `proxy_mode`·`mode`
  없음: `@caido/quickjs-types` 0.26.0 의 가로챈 `Request` 는 대상 호스트·포트·TLS 만 노출하고 클라이언트 주소·소스 포트·프록시 모드가 없음, 이후 SDK 의
  노출 여부는 Caido 런타임 실기기 미검증). 괄호 호스트 URL 은 Python `urlsplit` 의 IPv6·IPvFuture 검사까지 같게 처리(실패 시 URL 전체 `<masked:N>`). SDK 에 종료 이벤트가 없어 비활성화·재적재·
  Caido 종료 시 대기열·보존 이벤트 소실(복구: Caido HTTP 기록 내보내기 → `xraygun flows import <파일> --kind caido_json`). 시험 `tests/test_contrib_caido.py` 가 애드온 함수와의 동등성과 수집 계약을 검사하며 Caido 런타임 자체는 실기기 미검증.
- `contrib/burp-xraygun-forwarder`(Burp Suite Montoya 확장, Java 21, `compileOnly montoya-api:2025.12`, jar 에 `org.brotli:dec` 포함): `ProxyRequestHandler` 가 요청 수신·서버
  전송 시각, 리스너(`listenerInterface`), 기기 IP(`sourceIpAddress`, IPv6 축약형)를 `messageId` 별로 기록(최대 10000건)하고 `ProxyResponseHandler.handleResponseToBeSent`
  (가로채기·Match and replace 뒤 기기로 반환되는 응답)에서 요청·응답 한 쌍을 캡처해 `response` 이벤트 하나를 만든다. 네 처리기 모두 받은 메시지를 단일 인자
  `continueWith` 로 그대로 반환 (Montoya 규약상 주석 변경 없음, 관찰 전용, 처리기 예외는 흡수해 건수만 기록). 봉투는 `proxy_addon.build_event` 와 같은 키 순서·마스킹·`derived` 블록이며
  (`tests/test_contrib_burp.py` 가 골든 사례 21건을 `build_event` 출력과 비교, XRAYGUN_MITM_PYTHON 인터프리터에서는 Brotli 실제 해제까지 비교), Burp 대응:
  `flow_id` 무작위 UUID(`messageId` 는 `metadata.burp_message_id`), `source {"tool": "burp", "version": Burp 버전}`, `client.peername [기기 IP, null]`, `client.port null`
  (Montoya 2025.12 `InterceptedRequest`·`InterceptedResponse` 의 연결 정보는 `listenerInterface()`·`sourceIpAddress()`·`destinationIpAddress()` 뿐, 소스 포트·
  리스너 모드 없음 → `mode` 미전송, 실제 Burp 미검증), `client.sockname [리스너 주소, 포트]`(서버가 IPv6 를 `[주소]:포트` 리스너로 정규화), `server.peername [HttpService.ipAddress, 포트]`, `server.address [호스트, 포트]`, TLS 버전·암호군·SNI·ALPN·인증서 null,
  시각은 확장이 기록한 Proxy 처리 시점(요청 수신 = `timestamp_created`·`request.timestamp_start`, 서버 전송 = `request.timestamp_end`, 응답 수신 =
  `response.timestamp_start`, 기기 반환 = `response.timestamp_end`). Burp 원문의 `Transfer-Encoding: chunked` 는 `_dechunk` 규칙으로 해제, Content-Encoding
  gzip·x-gzip·deflate·br 는 출력 상한(본문 상한 + 4 KiB) 안에서만 해제, zstd 는 미해제. charset 은 `core.PyCodecs`(생성 자료 `pycodecs.json`, Caido 와 같은
  규칙, JDK `Charset` 미사용; UTF-8 은 최대 부분열마다 U+FFFD 1자로 `Py.unquote` 와 본문 해석에 공용), 미이식 코덱의 비ASCII 본문은 본문 전체 `<masked:N>`. 전송 규칙·상수는 애드온과 같음(`SERVER_MAX_EVENTS` 500, `POST_SOFT_LIMIT`
  7 MiB, 8 KiB 초과 gzip, `ATTEMPTS` 3, `BACKOFF_S`, `RETRY_BACKOFF_S` 1→2→5→10→30초, `RETRY_MIN_GAP_S` 2초, `QUEUE_BYTES_CAP` 128 MiB; 시험이 Java 상수와 애드온
  상수를 대조) + 압축 전 30 MiB 사전 분할, `User-Agent: xraygun-burp-forwarder/0.1.0`, JDK HttpClient HTTP/1.1·프록시 미사용·리다이렉트 미추종, 언로드 대기 `DRAIN_S` 5초.
  설정 키는 애드온 옵션과 같은 이름·범위·오류 문구(`xraygun_events`·`xraygun_insecure_env_proxy` 제외) + `xraygun_scope_only`·`xraygun_enabled`, 출처 순서 기본값 →
  Burp 환경 설정(설정 탭, 토큰 비저장) → 설정 파일(시스템 속성 `xraygun.burp.config` → 환경 변수 `XRAYGUN_BURP_CONFIG` → `$HOME/.xraygun/burp-forwarder.properties`).
  `xraygun_token` 은 줄바꿈·제어 문자·U+00FF 초과 문자를 설정 오류로 거부(값 미기록), 환경 변수 `XRAYGUN_INGEST_TOKEN` 값이 같은 문제면 전송 시 해당 배치를
  실패로 계수하고 경고(전송 스레드 유지), 요청 작성 중 런타임 예외는 상태 `-1`(`전송 요청 작성 실패(…) → 수집 주소·토큰 형식 확인`)로 실패 계수.
  연결 시험(`java -jar`·설정 탭)은 토큰 형식 오류를 종료 코드 64 로 보고.
  `java -jar xraygun-burp-forwarder-0.1.0.jar --url <수집 주소>` (`Main-Class com.xraygun.burp.core.Selftest`) 와 설정 탭 `연결 시험` 은 빈 배치를 보내 서버의
  400 `{"accepted": 0}` 을 연결·인증 정상으로 해석 (401·403·404·연결 실패 문구, 종료 코드 0·1·2, 콘솔 문자 집합이 한글을 표현하지 못하면 UTF-8 출력).
  실제 Burp·실기기 미검증 (README 13절 제한 사항).
- `xraygun/deviceproxy.py`(Android adb 백엔드, 기기 쓰기는 모두 `evidence_dir/flows/device_state.json` 에 기록): `android_proxy_status`(전역 `http_proxy`·
  `global_http_proxy_*`·PAC, `adb reverse --list`, `dumpsys connectivity` 의 네트워크별 프록시, `date +%s` → `device_skew_s`), `android_proxy_set(adb, host, port, *,
  usb=False)`(`PROXY_HOST_RX` 와 포트 1–65535, IPv6 리터럴 거부, 이전 값 저장 → `settings put global http_proxy` → 재확인 → 프로브; `usb` 면 `adb reverse` 먼저),
  `android_proxy_clear`(`http_proxy :0` → 키 삭제 → 도구가 등록한 reverse 제거), `android_proxy_probe`(기기 셸 `nc -w 3` HTTP/1.0 프로브와 거부·시간 초과·502 구분),
  `android_proxy_restore`, `ca_identity(path) -> CaIdentity(hash, sha256, subject, issuer, not_after, is_ca)`(표준 라이브러리 DER 해석, `subject_hash_old` = DER
  주체 MD5 앞 4바이트 리틀엔디언), `android_ca_check`(SDK 34 이상이고 비어 있지 않으면 Conscrypt APEX `/apex/com.android.conscrypt/cacerts`, 아니면
  `/system/etc/security/cacerts` 의 `<hash>.N` 지문 대조, 루트 셸이면 `/data/misc/user/<u>/cacerts-added`·`cacerts-removed` 와 zygote 마운트 네임스페이스 확인 →
  `ca_trust`), `android_ca_push`(`<hash>.0` → `/data/local/tmp/`, `<tool>-ca.cer`(DER) → `/sdcard/Download/`), `android_ca_install_script(identity, sdk,
  zygote_pids)`, `android_ca_install(adb, identity, token)`, `android_ca_uninstall`,
  `android_socket_table(adb, *, access=None)` → `{rows, access(shell|adb-root|su|None), boot_id, error}`(`/proc/net/tcp`·`tcp6`·`BOOT_ID_PATH` 를 한 번의 cat 으로,
  셸이 비면 루트 셸 재시도, 둘 다 없으면 `SOCKET_TABLE_DENIED`; `parse_boot_id`), `android_package_uids(adb, *, users=())` → `{uid: [패키지]}`(`pm list packages -U [--user N]`, 실패 시 `dumpsys package` 의 `appId=`),
  `parse_proc_net_tcp`(IPv4 리틀엔디언, IPv6 32비트 워드별 리틀엔디언, IPv4 사상 주소 정규화, 상태 코드 → 이름), `parse_pm_uids`, `parse_dumpsys_uids`,
  `packages_for_uid`(사용자 UID → appId 대체 조회), `ios_guidance(tool)`, `host_lan_addresses()`, `load_device_state`/
  `save_device_state`, `bind_demo_device(adb, evidence_dir)`.
- 시뮬레이션 기기 상태(`xraygun/checks/demo.py`): `make_adb(device, *, evidence_dir=None, state_file=None)` 은 `device: demo` 이면 `DemoAdb` 를
  `<evidence_dir>/flows/demo_device.json`(schema `xraygun.demo_device/1`: `settings`, `reverse`, push 파일·주입 CA 의 base64 `files`, `sdk`, `saved`)에 연결한다.
  프로젝트 증적 디렉터리를 아는 호출부(CLI `_project_adb` → `proxy`·`ca`·`doctor`·`pull`, `Engine.__init__`(증적 디렉터리 기본값 결정 뒤),
  트래픽 서비스의 전경 앱 샘플러, `hooks.doctor` 의 frida-server 버전 확인)는 모두 `evidence_dir` 을 넘기므로 CLI 호출과 서버 점검이 같은 시뮬레이션 기기를 본다
  (호출부 구조 검사 `tests/test_adb_demo.py::test_every_project_make_adb_call_binds_the_evidence_dir`). 파일은 원자적으로 기록하고 다른 프로세스가 바꾸면
  다음 프록시·CA 명령 전에 다시 읽으며, 연결·조회만으로는 만들지 않는다(첫 상태 변경 때 생성). 실기기 `Adb` 는 두 키워드를 쓰지 않는다.
- 시스템 CA 주입 게이트(설계 결정 D5): `ca install --dry-run` 은 기기에 쓰지 않고 tmpfs 섀도 마운트 + 셸·zygote·앱 마운트 네임스페이스 bind 스크립트 전문, 전제
  조건(루트 셸, SDK, zygote pid, 필요한 셸 도구), 롤백, 영속성 경고를 출력하며 조건 충족 시 확인 토큰(8자 16진, 10분, 같은 CA 지문에 묶임,
  `flows/ca_install.token`)을 발급한다. `--confirm TOKEN` 은 토큰·지문·만료를 확인한 뒤에만 실행하고(`set -e` 와 EXIT 트랩으로 중간 실패 시 tmpfs 해제) 출력을
  `flows/ca_install_<ts>.log` 에, 주입 기록(`hash, sha256, method: tmpfs, time, sdk, device, boot_id, log`)을 `device_state.json` 에 남기며 성공 뒤 토큰을 지운다.
  `boot_id` 가 바뀌면 재부팅으로 소멸했음을 알린다. 디스크 `/system` 수정, `remount`, `avbctl`, Magisk/KernelSU 모듈 설치, `iptables` 는 생성·실행하지 않는다.
  iOS 는 프록시·CA 설정을 CLI 로 하지 않고 `ios_guidance` 의 수동 절차만 출력한다(`proxy set/clear/probe/restore`, `ca push/install/uninstall` 은
  `iOS 는 CLI 설정 미지원 → xraygun proxy guide --ios 로 수동 절차 확인`).
- `xraygun/deviceproxy_ios.py`(iOS 탈옥 기기 신뢰 저장소, 읽기 전용): 순수 함수 `ca_digests(identity 또는 DER)` → `{sha1, sha256}`, `decode_tset(blob)` → `TsetDecode
  (constraints, error, format)`(XML·바이너리 속성 목록, 배열이 아니면 제약 없음), `result_value(constraint)`(`kSecTrustSettingsResult`, 없음·숫자 아님·
  SInt32 손실 변환이면 1), `ssl_server_match(constraint)` → `yes|no|maybe`(SecPVCMeetsConstraint 를 정책 OID `1.2.840.113635.100.1.3`·이름
  `sslServer` 평가에 적용: `kSecTrustSettingsPolicyOptions` 사전은 불일치, 정책 없는 `PolicyString` 은 불일치, 호스트 이름·키 용도 조건은 maybe,
  `kSecTrustSettingsApplication` 은 iOS 에서 무시), `evaluate_tls_trust(constraints, *, self_signed)` → `TlsTrust(outcome trust|deny|unspecified|invalid|
  conditional, reason, index, result, conditional)`(자체 서명 + 빈 배열 = 제약 없는 앵커, 첫 일치 사전의 결과, 자체 서명은 TrustRoot·비자체 서명은
  TrustAsRoot 일 때만 앵커), `read_trust_store(path)` → `TrustStoreSnapshot(schema sha1|sha256|sha256-uuid, columns, rows, total, truncated)`
  (`PRAGMA table_info(tsettings)` 로 형식 판별, 최대 5,000행, 연결은 반환 전 닫음), `classify_trust(snapshot, identity)` → `{state full|partial|absent,
  detail, ca_trust, matches, same_subject_other, store, digests}`, `result_lines`/`judgement_line`/`next_step_line`/`record_line`; SSH 계층
  `parse_ssh_target(spec, *, user=, key=)` → `SshTarget`(`PROXY_HOST_RX`, `SSH_USER_RX`, 포트 1–65535, 키 파일 존재 확인), `ssh_argv`/`scp_argv`
  (`BatchMode=yes`, `PreferredAuthentications=publickey`, `PasswordAuthentication=no`, `StrictHostKeyChecking=yes`(사용자 ssh 설정의 accept-new·no 보다 우선),
  `ConnectTimeout=10`, `ServerAliveInterval=5`, `-i KEY -o IdentitiesOnly=yes`, `--` 뒤 대상; `scp_argv(target, remote_spec | [remote_spec…], dest)`), `classify_ssh_failure(rc, stderr, target)` → `SshError(kind)`(`SSH_FAILURE_KO`: hostkey-changed, hostkey, auth,
  resolve, refused, timeout, unreachable, closed, tool-missing, missing, denied, too-large, command-timeout, other), `SshTransport(target, timeout=60)
  .fetch_trust_store(dest_dir)` → `FetchResult`(scp 1회로 정확한 세 경로(주 파일·`-wal`·`-journal`) → 주 파일 실패 유형이 tool-missing·missing 이면 ssh 원격
  cat 으로 받거나 재확인, 없는 부속 파일은 정상, `-shm` 은 받지 않음; 파일별 32 MB 상한을 `_run_bounded(..., limit=, watch=)` 가 받는 동안 감시(scp 로컬 파일
  크기)하거나 표준 출력 바이트로 세어(cat, `sink` 파일로 바로 기록) 넘으면 프로세스 그룹 종료·too-large, 해석 전 파일별 크기 재확인; 시간 초과 시 프로세스 그룹
  종료), `ios_ca_check(identity, target)` → `dict`(임시 디렉터리 사본 해석 후 삭제); `decode_tset` 은 크기 1MB·중첩 32단계(`MAX_TSET_DEPTH`)·값 10,000개
  (`MAX_TSET_NODES`, 공유 참조 재방문 포함) 상한을 넘는 속성 목록을 해석 오류로 처리, `constraints_json` 은 32단계 넘는 부분을 `<중첩 상한 초과>`, 다른 행의
  해석 불가 인증서는 비교에서 제외(`_row_cert`), 그 밖의 해석기 오류는 `TrustStoreError(TRUST_STORE_PARSE_ERROR)`. 근거 소스: Apple Security
  (github.com/apple-oss-distributions/Security) 태그 59306·59754·60158·60420·61040·61439 의 `trust/trustd/SecTrustStoreServer.c`,
  `trustdFileLocations.m`, `SecPolicyServer.c`, `SecCertificateSource.c`, `trust/headers/SecTrustSettings.h`, `OSX/utilities/SecFileLocations.c`.
  로컬 사본(`ca check --db FILE`): `copy_local_trust_store(source, dest_dir)`(원본은 읽기만, 같은 디렉터리의 `<이름>-wal`·`<이름>-journal` 과 함께 임시
  디렉터리에 `TrustStore.sqlite3`(+ 접미사)로 복사, 정규 파일만, 파일별 `MAX_STORE_BYTES` 상한, `FetchResult(method="file", remote_path=원본 경로)`),
  `ios_ca_check_file(identity, source)` → SSH 경로와 같은 모양의 `dict`(`method: file`, `source_path`, `target`·`remote_path` 없음; 사본 오류·해석 실패는
  `TrustStoreError`: `LOCAL_COPY_MISSING`·`LOCAL_COPY_TOO_LARGE`·`LOCAL_COPY_UNREADABLE`·`TRUST_STORE_PARSE_ERROR`). `next_step_line` 의 재확인 명령은 판정
  경로를 따른다 (`RECHECK_HINT`: `--ssh` 는 같은 명령, `--db` 는 새 사본).
  CLI `ca check --ssh`·`--db` 는 판정이 `system`·`none` 이고 표준 입력이 터미널이면 확인 질의(`활성 캡처 세션에 ca_trust=… 기록 (iOS 신뢰 저장소 판정, 서버 …)`) 뒤
  `ca install --confirm` 과 같은 `POST /api/flows/session` `update`(`ca_trust`·`ca_hash`·`ca_fingerprint`, 서버 주소 `ProjectConfig.server_url`)로 기록한다
  (`cli._report_ios_trust`). `--yes` 는 질의 없이 기록(비대화형 입력에서도), 비대화형 입력이고 `--yes` 가 없으면 `IOS_RECORD_SKIPPED_NONINTERACTIVE`
  (`--yes` 재실행·수동 기록 안내). `--json` 은 판정 문서를 출력하고 질의하지 않으며 `--yes` 면 기록 결과 `recorded {ok, session, ca_trust, server, error}`
  (`cli._record_session_trust`)를 덧붙인다. 오용 거부: `--ssh`·`--db` 없는 `--yes`(`YES_ORPHAN`), `--ssh` 와 `--db` 동시 지정(`SSH_DB_CONFLICT`),
  Android 프로젝트의 `--db`(`DB_ANDROID_UNSUPPORTED`). 실기기 미검증 항목은 README 13절 `한계와 위험`.

### 13.16 리포트 형식 버전 3 (`xraygun/report.py`)

- `REPORT_FORMAT_VERSION = 3`. Markdown 은 `## 아티팩트` 다음, `## 요약` 앞에 `## 후킹 관찰`(`hooks_lines`: 세션·기기·모드·부착·종료·재부착, 상태, Frida 호스트·기기
  버전 일치·런타임, 스크립트 수(관측·프로브·우회·사용자)와 표 `스크립트 · 출처 · 모드 · 상태 · 이벤트 · 오류 · 연결 항목`, 우회 스크립트 적용 구간, 세션 종료 이력,
  복원 세션, 기기·호스트 시각 차이, 증적 디렉터리)과 `## 트래픽 요약`(`traffic_lines`: 캡처 세션 표 `세션 · 앱 · 기기 · 프록시 · 전송 · CA 신뢰 · TLS 하한 하향 · 기기
  신뢰 변경 · 우회 스크립트 · 후킹 세션 · 플로우 · TLS 실패 · 마커 · 시작 · 종료 (사유)`(마커는 `session_markers_text`: `consent 20:19:54; phase 로그인 20:21:00`),
  종류·귀속별 건수, 호스트 인벤토리 상위 30(1차 도메인 우선), `피닝 평가` 제목 줄과 하위 항목(`pinning_lines`: `pinning_rows` 의 1차 도메인별 행
  `{host}: ca_trust=none … / ca_trust=user … / ca_trust=system … → 결론` 을 `  - ` 로 들여씀), 집계, 가져오기 기록, 마스킹 수준, 증적 `flows/flows.jsonl`)을 싣는다.
  해당 스냅샷 키가 null 이면 절을 생략한다. 항목 상세에는 `pinned_lines(state)` 의 `- 수동 지정 증적: {플로우|후킹 이벤트} {참조} {라벨} ({비고}, {시각})` 줄이 붙고,
  대상이 저장소에 없으면(`annotate_pins`: `present: false`) ` → 현재 저장소에 없음 (증적 파일 참조)` 가 덧붙는다. 판정 줄은 `evaluated_at` 이 `updated_at` 과 다르면
  `(최근 실행 …)` 을 병기한다.
- JSON 리포트: 최상위 `hooks`(후킹 `status()` 또는 null), `traffic`(`{stats, sessions, hosts, pinning}` 또는 null; `pinning` 은 `pinning_rows` 의 호스트별 평가 문자열
  목록, 제목 접두 없음), 항목별 `pinned`(`present` 포함)와 `evaluated_at`. 이전 판독기는 없는 키를 무시한다. `xraygun report --format json` 은 `/api/snapshot` 에 `/api/flows/sessions`·`/api/flows/hosts` 를 덧붙여 렌더링한다.
