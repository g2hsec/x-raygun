# xraygun Caido 전달 플러그인 (caido-xraygun-forwarder)

Caido 백엔드 플러그인. Caido 프록시를 거친 요청·응답 쌍마다 `xraygun.flow/1` `response` 이벤트를 만들어 xraygun 수집 API(`POST /api/flows`)로
배치 전송. mitmproxy 애드온(`xraygun/proxy_addon.py`)과 같은 필드·마스킹 모드·본문 규칙·전송 보호 규칙(Content-Length, Bearer 토큰, 배치 500건,
8 MiB) 적용. 기본 마스킹 수준은 `off`: 비밀번호·토큰·쿠키·개인정보가 원문 그대로 전송되므로 수집 주소는 루프백(또는 ssh -L 터널) 사용 권장. 점검 권한이 확인된 자기 소유 앱·테스트 기기의 트래픽 관찰 전용 (SDK 이벤트 자체가 읽기 전용, 요청·응답 수정 없음).

상태: 핵심 모듈·진입점·빌드 묶음은 node 와 QuickJS 엔진(WASM 빌드)에서 실행 확인, Caido 런타임 자체에서는 미실행 (개발 환경에 Caido 없음).
운영자 Caido 에서 확인할 항목은 9절 `실기기 미검증` 목록.

## 1. 구성

| 경로 | 내용 |
|---|---|
| `manifest.json` | 플러그인 패키지 정보: id `xraygun-forwarder`, backend 플러그인 1개(진입점 `backend/index.js`, runtime `javascript`), 프런트엔드 없음 |
| `src/core.js` | 순수 JavaScript 핵심 모듈 (import 는 생성 자료 `./pycodecs.js` 하나): 마스킹, Python 코덱과 같은 charset 해석, 본문 서술자, 이벤트 생성, 배치·재시도·보존 대기열, 설정 검증, Caido SDK 연결(`CaidoBridge`) |
| `src/pycodecs.js` | 생성 파일 (직접 수정 금지): Python 3.13 codecs 의 charset 별칭·1바이트 표·KS X 1001 표·EUC-KR 조합 순서열. 생성기 `contrib/tools/gen_pycodecs.py` (Burp 확장의 `pycodecs.json` 과 같은 자료) |
| `src/index.js` | Caido 진입점 `init(sdk)`: `sdk.events.onInterceptResponse` 등록, `caido:http` 의 `fetch` 로 전송, `crypto` 모듈의 SHA-256 사용 |
| `build.mjs` | 외부 의존성 없는 빌드: 단일 ESM 묶음과 `dist/plugin_package.zip` |
| `package.json` | node 스크립트 정보 (의존성 없음, `npm run build` = `node build.mjs`) |
| `test/harness.mjs` | node 시험 구동기 (`tests/test_contrib_caido.py` 가 사용) |
| `test/stubs/caido-http.mjs` | 시험용 `caido:http` 대체 모듈 (Request 본문은 Blob 만 허용) |
| `test/quickjs-check.mjs` | 선택 도구: QuickJS WASM 엔진에서 빌드 묶음의 `init(sdk)` 경로 실행, node 결과와 전송 바이트 비교 |

## 2. 빌드

```
cd contrib/caido-xraygun-forwarder
node build.mjs
node build.mjs --out ../../dist-caido
```

- node 20.6 이상, 패키지 설치 없음. 결과: `dist/plugin_package/` (`manifest.json`, `README.md`, `backend/index.js`)와 `dist/plugin_package.zip`.
- 배치 구조는 공식 빌드 도구 `@caido-community/dev` 0.1.7 의 결과와 같음 (압축 파일 루트의 `manifest.json`, 백엔드 진입점 ESM 단일 파일).
- 묶음: `src/pycodecs.js`·`src/core.js` 의 export 키워드를 떼고 `src/index.js` 의 `./core.js` import 자리에 넣은 단일 파일, 외부 모듈은 `caido:http` 하나.
- charset 자료 갱신 (Python 코덱이 바뀐 경우만): `python contrib/tools/gen_pycodecs.py` → `src/pycodecs.js` 와 Burp 확장의 `pycodecs.json` 을 함께
  다시 씀 (생성 전 참조 해석기와 실제 Python 코덱의 일치를 모든 1·2바이트 열로 자기 검증), `--check` 는 갱신 필요 여부만 확인.
- 빌드는 manifest 필수 항목과 버전 일치(`manifest.json`·`package.json`·`src/core.js` 의 `FORWARDER_VERSION`)를 검사하고, 같은 입력이면 같은
  ZIP 바이트(무압축, 고정 시각) 생성.

## 3. 설치 (Caido)

1. Caido 의 Plugins 화면에서 패키지 파일 설치로 `dist/plugin_package.zip` 선택 (GraphQL 스키마의 `installPluginPackage` 파일 원본과 같은 기능,
   화면 이름은 Caido 버전에 따라 다를 수 있음 → 실기기 미검증).
2. 플러그인 목록에서 `xraygun forwarder` 활성 확인. Caido 백엔드 로그에 다음 한 줄 기록.

```
[xraygun] xraygun 전송 시작 → http://127.0.0.1:8765/api/flows (세션 auto, 배치 20건·200ms, 마스킹 off, 토큰 미설정)
```

3. 프런트엔드 화면 없음: 설정은 4절의 Caido 환경 변수, 상태는 백엔드 로그(`[xraygun]` 접두)와 백엔드 API 함수 `status`.

## 4. 설정 (Caido 환경 변수)

Caido 의 Environment 화면에서 Global 환경(또는 선택 환경)에 변수 추가. 플러그인은 `sdk.env.getVar(이름)` 으로 읽고, 값이 없으면 Caido 프로세스의
환경 변수(런타임이 `process.env` 를 제공할 때)를 읽음. 5초마다 다시 읽어 바뀐 값만 적용. 잘못된 값이 하나라도 있으면 값마다 다음 형식의 오류를
기록하고 이전 설정(처음이면 기본값) 유지.

```
[xraygun] 설정 오류: XRAYGUN_BATCH_SIZE 값 "0" → 1 이상 500 이하 정수 필요 → 이전 설정 유지
```

| 변수 | 기본값 | 범위 | 의미 (mitmproxy 애드온 옵션) |
|---|---|---|---|
| `XRAYGUN_URL` | `http://127.0.0.1:8765/api/flows` | http·https 주소 | 수집 주소 (`xraygun_url`). 루프백 외 호스트면 1회 경고 |
| `XRAYGUN_INGEST_TOKEN` | 비움 | 문자열 | Bearer 토큰 (`xraygun_token`, xraygun 의 `traffic.ingest_token` 과 같은 값). Caido 비밀(secret) 변수 권장, 로그·상태에는 `설정`/`미설정` 만 표시. 앞뒤 공백·줄바꿈은 제거, 그 뒤에도 줄바꿈·제어 문자·Latin-1 밖 문자(HTTP 머리 값으로 보낼 수 없는 문자)가 있으면 설정 오류 `XRAYGUN_INGEST_TOKEN 값 (N자, M번째 문자 U+XXXX) → 줄바꿈·제어 문자 없는 Latin-1 문자열 필요 → 이전 설정 유지` (토큰 값은 기록하지 않음) |
| `XRAYGUN_SESSION` | `auto` | 캡처 세션 id | `auto` 는 서버의 활성 세션 (`xraygun_session`) |
| `XRAYGUN_BODY_LIMIT` | `262144` | 0–4194304 | 메시지별 전송 본문 상한 바이트, 전체 본문의 크기·SHA-256 은 항상 전송 (`xraygun_body_limit`) |
| `XRAYGUN_MASK_HEADERS` | `true` | true·false | `XRAYGUN_MASK_MODE` 가 partial·full 일 때만 적용, false 면 헤더 원문 전송 (`xraygun_mask_headers`) |
| `XRAYGUN_MASK_MODE` | `off` | off·partial·full | off 는 원문 그대로 전송, partial 은 비밀값을 가리되 JWT 는 헤더·클레임 유지 후 서명만, full 은 비밀값 전체 (`xraygun_mask_mode`, `traffic.mask_mode` 와 맞춤) |
| `XRAYGUN_BATCH_SIZE` | `20` | 1–500 | 배치당 이벤트 수 (`xraygun_batch_size`) |
| `XRAYGUN_BATCH_MS` | `200` | 10–60000 | 배치 최대 대기 ms (`xraygun_batch_ms`) |
| `XRAYGUN_QUEUE` | `10000` | 100–1000000 | 대기열 상한 건수, 연결 실패 보존 포함 (크기 상한 128 MiB) (`xraygun_queue`) |
| `XRAYGUN_LISTENER` | 비움 | 호스트:포트 | Caido 리스너 주소를 모든 이벤트의 `client.sockname` 으로 전송 → xraygun 의 `traffic.proxy_listen` 과 같으면 귀속 방법 `listener` 기록 (리스너가 하나일 때만 정확, IPv6 는 `[::1]:8080` 표기: 8절) |
| `XRAYGUN_IN_SCOPE_ONLY` | `false` | true·false | true 면 Caido 기본 범위(`sdk.requests.inScope`) 안의 요청만 전달 |

참 값은 `true`·`1`·`yes`·`on`, 거짓 값은 `false`·`0`·`no`·`off` (대소문자 무시).

## 5. 전달 규칙

- 이벤트: 요청·응답 쌍마다 `response` 이벤트 1건, 필드는 애드온 `build_event` 와 같음 (`schema`, `event`, `session`, `source`, `flow_id`, `flow_type`,
  `live`, `is_replay`, `marked`, `comment`, `metadata`, `timestamp_created`, `client`, `server`, `request`, `response`, `error`, `websocket`,
  `derived`). `source` 는 `{"tool": "caido", "version": <Caido 버전>}` → xraygun 통계의 출처 `Caido`. 시험이 같은 스냅숏에 대한 애드온 결과와의
  동일성 확인.
- 수준 `off` (기본값): 헤더·URL·쿼리·본문을 가리지 않고 원문 그대로 전송, `derived` 블록은 `full` 과 같게 작성. 저장 형태는 서버의
  `traffic.mask_mode` 가 결정.
- 수준 `partial`·`full` (전송 전, 파생 후 마스킹): 애드온과 같은 키·정규식. 자격증명 헤더(Authorization 스킴 유지, Cookie 값만, Set-Cookie 속성 유지), 그 밖의 헤더
  값 안의 JWT·URL 토큰, URL 의 토큰 쿼리 키·20자 이상 base64url 경로 구간·userinfo·프래그먼트 토큰, 본문의 자격증명 키(JSON·폼·multipart·XML),
  JWT(`full` 전체, `partial` 서명만). JWT 정보(alg·exp·iat 등)와 토큰 쿼리 키는 수준과 무관하게 먼저 `derived` 블록에 기록. 개인정보 패턴·입력 마커는 서버가 판정.
- 본문: Content-Type 우선 바이너리 판정(그다음 NUL 바이트, 출력 가능 비율) → base64, 텍스트는 charset 해석 후 본문 상한까지. charset 은 애드온의
  `codecs.lookup` 과 같은 이름 해석(대소문자·구두점 정규화, Python 별칭: `ks_c_5601-1987`·`ksc5601`·`korean` → euc_kr, `uhc`·`ms949` → cp949 등)과 같은
  해석 규칙(잘못된 바이트의 대체 문자 개수 포함)으로 UTF-8·UTF-8-SIG·UTF-16·UTF-32 계열, Python 의 1바이트 표 코덱 73종(latin-1·cp1252·iso8859-*·
  koi8-*·cp437·EBCDIC 등), euc_kr(KS X 1001:1998 부속서 3 조합 순서열 포함)·cp949 를 해석 → 한국어 키(계좌번호·비밀번호·주민)의 값도 애드온과 같은 규칙 적용.
  이름은 있지만 해석 예외를 내는 코덱(base64·idna 등)은 애드온처럼 UTF-8, 알 수 없는 이름은 BOM 판정 후 UTF-8. 이식하지 않은 Python 코덱(일본어·중국어
  다중 바이트, ISO-2022, HZ, UTF-7, johab, unicode_escape 계열, Windows 전용 mbcs·oem)은 본문이 그 코덱에서도 원문 그대로 해석되는 ASCII 일 때만 같은
  텍스트, 아니면 본문 창 전체를 자리표시자 하나(`<masked:N>`, N = 본문 상한 이내 바이트 수, 자리표시자가 상한보다 길면 빈 문자열)로 전송. 해석 결과를
  보장할 수 없으므로 `off` 에서도 같음 (이 경우 본문 JWT 파생 정보 없음). gzip·x-gzip·deflate 는
  출력 상한(본문 상한 + 4 KiB) 안에서만 내장 inflate 로 해제 (QuickJS 런타임에 zlib 모듈 없음), 상한 초과 시 앞부분 + `truncated`, 크기 미상,
  SHA-256 은 전송 바이트 기준. br·zstd 는 해제하지 않고 `decoded: false`. Transfer-Encoding chunked 는 형식이 끝까지 맞을 때만 해제. 4 MiB 초과
  본문은 해시 계산 후 앞부분만 보관.
- 전송: `{"schema": "xraygun.flow/1", "events": [...]}` 배치, `Content-Length` 항상 포함, `Authorization: Bearer <토큰>`(설정 시),
  `User-Agent: xraygun-caido-forwarder/0.1.0`, 배치 500건 이하. gzip 압축 없음 (QuickJS 런타임에 압축 모듈 없음) → 본문 7 MiB 를 넘는 배치는 절반
  분할, 단일 이벤트는 본문 텍스트를 비우고 `truncated` 표시 후 전송 (서버 상한 8 MiB 준수).
- 재시도: 408·425·429·500·502·503·504 는 배치당 3회 시도(250→500ms 대기), 413·429 는 배치 절반 분할, 413 단일 이벤트는 본문 텍스트 생략 후 1회
  재전송. 401·403·404·411 등은 재시도 없이 실패 계수와 원인 문구 (`xraygun 전송 실패 누적 N건: 수집 토큰 불일치(401) → …`).
- 연결 실패: 실패로 세지 않고 대기열에 보존, 1→2→5→10→30초 간격 재시도 (새 이벤트가 오면 마지막 시도 2초 뒤 재시도), 재연결 시 순서대로 전송.
  상한(`XRAYGUN_QUEUE` 건·128 MiB) 초과분만 폐기하고 `수집 서버 미연결 중 보존 대기열 상한 초과 → 이벤트 폐기 …` 기록. 보존은 플러그인이 실행 중인 동안만
  유지 (플러그인 비활성화·재적재·Caido 종료 시 남은 이벤트는 전송되지 않음 → 8절 복구 경로).
- 순환 방지: User-Agent 가 `xraygun-caido-forwarder/` 로 시작하거나 수집 주소(호스트·포트·경로)로 가는 요청은 전달하지 않음
  (`caido:http` 요청은 Caido 프록시를 거치지 않지만 운영자 프록시 설정에 따른 순환을 차단).
- 흐름 id: `caido-<무작위 16진 8자리>-<Caido 요청 id>`. Caido 프로젝트가 바뀌면 접두 교체 (프로젝트마다 요청 id 가 다시 시작 → 서버 중복 제거
  키 `live|<flow_id>` 충돌 방지). Caido 요청·응답 id 와 왕복 시간은 `metadata` (`caido_request_id`, `caido_response_id`, `caido_roundtrip_ms`).

필드 대응 (Caido 백엔드 SDK → xraygun.flow/1):

| 필드 | 출처 |
|---|---|
| `request.host`·`port`·`scheme` | `Request.getHost()`·`getPort()`·`getTls()` |
| `request.method`·`path` | `getMethod()`, `getPath()` + `?` + `getQuery()` |
| `request.headers`·`http_version`, `response.headers`·`reason`·`http_version` | `getRaw().toBytes()` 의 시작 줄·헤더 (순서·중복 유지). 본문 4 MiB 초과 또는 원시 형식 없음 → `getHeaders()` (버전 미상) |
| `request.host_header`·`pretty_host`·`pretty_url` | Host 헤더 (원시 형식의 `:authority` 로 대체) |
| `request.body`·`response.body` | `getBody().toRaw()` |
| `timestamp_created`·`request.timestamp_start` | `Request.getCreatedAt()` |
| `response.status_code`·`timestamp_end` | `Response.getCode()`·`getCreatedAt()` |
| `server.address`, `client.tls`·`server.tls` | `[getHost(), getPort()]`, `getTls()` |
| `client.sockname` | `XRAYGUN_LISTENER` (설정 시) |
| null 로 전송 | 클라이언트 주소(`peername`)·소스 포트(`client.port`), TLS 버전·암호군·SNI·ALPN, 연결 시각 (SDK 에 없음) |

`client`·`server` 사전은 애드온 `_conn` 과 같은 키·순서 (`client.port` 포함, mitmproxy 프록시 모드 전용 `proxy_mode`·`mode` 는 없음 → 애드온의 프록시 모드
없는 연결과 같은 키 집합). 시험이 애드온 `_conn` 결과와 키·순서를 비교하므로 애드온 연결 형식이 바뀌면 시험 실패로 드러남.

## 6. 확인 절차 (운영자 환경)

1. `xraygun serve -p xraygun.yaml` 실행 (`traffic.enabled: true`). `traffic.ingest_token` 을 쓰면 같은 값을 Caido 변수 `XRAYGUN_INGEST_TOKEN` 에 설정.
2. 기기 프록시를 Caido 리스너로 설정하고 Caido CA 신뢰 ([트래픽과 프록시](../../docs/guide/ko/traffic.md), Caido CA 는 `http://<호스트>:8080/ca.crt`).
3. 앱 사용 후 Caido 백엔드 로그의 `[xraygun]` 줄 확인: `전송 시작`, 실패 시 `수집 서버 연결 실패(…) → 대기열 보존 N건` 또는
   `xraygun 전송 실패 누적 N건: …`.
4. `xraygun flows stats` 의 출처에 `Caido` 건수 증가, `xraygun flows list --limit 5` 로 최근 플로우, `xraygun flows show <id>` 로 헤더·본문 확인 (저장 형태는 `traffic.mask_mode`).
5. 대시보드 `트래픽` 탭에서 요청을 골라 같은 헤더·본문과 `받은 곳`(`caido`) 확인.

## 7. 시험

```
python -m pytest tests/test_contrib_caido.py -q
```

- node 20.6 이상 필요 (없으면 건너뜀, `caido:http` 대체 모듈은 node 22.15 이상의 `module.registerHooks`, 그 아래는 `module.register` 로 적재). 시험은 `test/harness.mjs` 로 핵심 모듈·진입점·빌드 묶음을 실행하고 xraygun 의 실제 함수
  (`parsers.envelope_error`, `parsers.normalize_event`, `masking.derive_and_mask`, `server.decompress_ingest`, `server.parse_ingest_body`)로 결과 검사.
- 범위: manifest·버전·결정적 빌드, 마스킹·JWT 파생·바이너리 판정·charset·SHA-256·base64·inflate 의 애드온 동등성, charset 해석의 Python 코덱
  동일성(이식 코덱 전부의 전체 바이트, euc_kr·cp949 의 모든 2바이트 쌍, UTF 계열 오류 경계 무작위 열, `codecs.lookup` 이름 해석 2,000여 개 변형),
  EUC-KR·ks_c_5601-1987·cp949·utf-16-le 본문의 이벤트 동일성과 `partial`·`full` 의 서버 저장값 비밀값 부재, `off` 의 원문 전송과 `derived` 동일성, 미이식 코덱의 전체 마스킹, 괄호 호스트 URL(`urlsplit` 의
  IPv6·IPvFuture 검사)과 대소문자 무시 정규식의 U+0130·U+0131 일치, `client`·`server` 키·순서의 애드온 `_conn` 일치, 토큰 형식 검사, 같은 스냅숏의 이벤트 동일성,
  본문 절단·바이너리·chunked·HTTP/2 `:authority`, 로컬 수신기(127.0.0.1:8923)로 배치·Content-Length·토큰·5xx 재시도·413/429 분할·본문 생략
  재전송·401 실패 계수·연결 실패 보존과 순서 유지·보존 상한 폐기·7 MiB 분할·설정 오류 처리·범위 필터·순환 방지, `caido:http` 대체 모듈로
  `init(sdk)` 경로와 빌드 묶음, 실제 xraygun 서버(`POST /api/flows` → 저장소) 수집, 한국어 문구 규칙.
- 선택 점검 (시험 묶음 밖): QuickJS 엔진에서 빌드 묶음 실행.

```
npm install --prefix /tmp/qjs quickjs-emscripten-core @jitl/quickjs-wasmfile-release-sync @jitl/quickjs-ng-wasmfile-release-sync
node build.mjs --out /tmp/qjs/out
node test/quickjs-check.mjs /tmp/qjs/node_modules /tmp/qjs/out/plugin_package/backend/index.js
```

  quickjs-emscripten 0.31.0 의 QuickJS·quickjs-ng 두 엔진 모두 node 와 같은 전송 바이트·헤더 확인 (유니코드 정규식 문자 집합의 `\-` 를 QuickJS 가
  거부하는 문제를 이 점검으로 발견해 수정).

## 8. 한계

- TLS 핸드셰이크 실패(`tls_failed_client`)·TLS 협상(`tls_established_client`)·WebSocket 메시지(`websocket_message`)·비HTTP TCP(`tcp_end`/`tcp_error`)·
  응답 없는 요청(`error`) 이벤트 미전송: Caido 백엔드 SDK 의 이벤트는 `onInterceptRequest`·`onInterceptResponse`·`onProjectChange`·`onUpstream`·
  `onFindingCreated` 뿐. 피닝 사다리(NETWORK-04/05/06)의 핸드셰이크 실패 증적은 mitmproxy 애드온 경로에서만 수집되고 Caido 경로는 복호화된
  플로우(`decrypted`)만 제공.
- TLS 버전·암호군·SNI·ALPN·클라이언트 주소 없음 → TLS 하한(NETWORK-03) 협상 근거 없음, 귀속은 세션·호스트 분류·UA 기반 (`XRAYGUN_LISTENER` 설정 시
  `listener` 방법 추가).
- br·zstd 본문 미해제. 이식하지 않은 Python 코덱(일본어·중국어 다중 바이트 등, 5절)의 비ASCII 본문은 `off` 에서도 본문 전체를 자리표시자로 전송 (원문 증적이 필요하면
  mitmproxy 애드온 또는 Caido 내보내기 파일 가져오기 사용).
- 종료 처리 없음: Caido 백엔드 SDK(`@caido/sdk-backend` 0.59.1·`@caido/quickjs-types` 0.26.0 형식 선언)에 플러그인 종료·언로드 이벤트가 없어
  비활성화·재적재·Caido 종료 시 전송 대기열과 연결 실패 보존 이벤트(최대 `XRAYGUN_QUEUE` 건·128 MiB)가 전송되지 않고 사라지며 애드온 `done()`·Burp 확장의
  `xraygun 전송 종료 … 미전송 N건` 요약 줄도 없음. 수집 서버 중단 중에 플러그인을 끄거나 Caido 를 종료했다면 Caido HTTP 기록을 내보내(JSON 또는 CSV)
  `xraygun flows import <파일> --kind caido_json`(또는 `caido_csv`)으로 가져와 빈 구간 보충 (가져오기는 sha256 같은 파일 재가져오기를 건너뜀).
- IPv6 리스너: `XRAYGUN_LISTENER` 가 IPv6(`[::1]:8080`)면 서버가 `client.sockname` 을 `[::1]:8080` 표기로 정규화하고 (호스트, 포트) 키로 비교해
  `traffic.proxy_listen: "[::1]:8080"` 과 같으면 귀속 방법 `listener` 기록 (P14, 이전 `::1:8080` 불일치 해소; Caido 런타임의 IPv6 리스너 운용은 실기기 미검증).
- 클라이언트 소스 포트·프록시 모드: SDK(`@caido/quickjs-types` 0.26.0)의 가로챈 `Request` 는 대상 호스트·포트·TLS 만 노출하고 클라이언트 주소·소스 포트·
  프록시 모드가 없어 `client.port: null`, `mode` 미전송 → 소켓 소유자 UID 귀속 미적용 (이후 SDK 의 노출 여부는 Caido 런타임 실기기 미검증).
- 배치 gzip 미사용 (본문 크기 그대로 전송).
- `XRAYGUN_LISTENER` 는 모든 이벤트에 같은 값 (요청별 리스너 정보가 SDK 에 없음).

## 9. 실기기 미검증

Caido 런타임이 개발 환경에 없어 다음 항목은 운영자 Caido 에서 확인 필요.

1. 패키지 설치·적재: Plugins 화면의 설치 절차와 화면 이름, manifest 수락 (형식은 `@caido/plugin-manifest` 0.3.0 의 JSON Schema 로 확인).
2. `onInterceptResponse` 호출 범위: 프록시 트래픽만인지, Replay·Automate 요청 포함 여부.
3. `Body.toRaw()` 내용: Content-Encoding 해제 전 원문인지, chunked 틀 포함 여부 (두 경우 모두 처리: gzip 매직이 없으면 `decoded: false` 로 원문 해석,
   chunked 는 형식이 맞을 때만 해제).
4. `getRaw().toBytes()` 의 HTTP/2 표현 (HTTP/1 형식 텍스트로 추정, `:authority` 대체 처리).
5. `caido:http` 의 `fetch`: `Content-Length` 헤더 지정 허용 여부와 Blob 본문 길이 처리. 지정이 거부되면(오류 문구에 Content-Length 포함) 경고
   `caido:http 가 Content-Length 헤더 지정을 거부 → 헤더 없이 본문 길이로 전송 …` 1회 후 헤더 없이 재전송하고, 런타임이 길이를 붙이지 않으면 서버가
   411 로 거부 → 실패 문구 `Content-Length 없는 요청(411) → Caido fetch 구현의 길이 헤더 전송 여부 확인`. `AbortController` 시간 초과, 응답 `text()`.
6. 동적 `import("crypto")` 의 `createHash("sha256")` (실패 시 내장 SHA-256, 로그 `crypto 모듈 미사용 → 내장 SHA-256 구현으로 본문 해시 계산`).
7. `sdk.env.getVar` 의 비밀 변수 값 반환, Caido 프로세스의 `process.env` 제공 여부.
8. `sdk.runtime.version`·`sdk.meta.version()` 값, 프런트엔드 없는 패키지에서 `sdk.api.register` 동작.
9. 백엔드 로그의 위치·형식.
10. 대량 트래픽에서의 처리량 (내장 inflate·SHA-256 대체 구현은 QuickJS 에서 node 보다 느림 → `XRAYGUN_BODY_LIMIT` 로 조절).
11. 플러그인 비활성화·재적재·Caido 종료 시 동작 (형식 선언에 종료 이벤트가 없어 대기열 소실로 가정, 8절), Caido HTTP 기록 내보내기 화면 이름과
    JSON·CSV 열 구성이 xraygun 가져오기 형식(`caido_json`·`caido_csv`)과 맞는지.
12. Caido 런타임의 `caido:http` 가 줄바꿈 등이 든 머리 값을 거부하는 방식 (설정 단계에서 토큰을 검사하므로 정상 설정에서는 발생하지 않음).

확인 근거: Caido 개발자 문서(developer.caido.io)의 backend events·fetch·QuickJS 모듈 안내와 npm 공식 형식 선언 `@caido/sdk-backend` 0.59.1,
`@caido/quickjs-types` 0.26.0, `@caido/plugin-manifest` 0.3.0, 빌드 배치 구조 `@caido-community/dev` 0.1.7. 문서에 없는 사항은 위 목록에 기록.

## 10. 라이선스와 출처

- 플러그인 코드: xraygun 과 같은 Apache License 2.0 (저장소의 `LICENSE`)
- URL·IP 주소 해석과 charset 자료: Python 표준 라이브러리에서 옮김, PSF License Version 2
- inflate 해제기: puff 2.3 을 옮기고 고침, zlib License

고지 전문은 `THIRD_PARTY_NOTICES.txt` 에 있으며, 빌드한 `backend/index.js` 의 머리말에도 들어간다.
