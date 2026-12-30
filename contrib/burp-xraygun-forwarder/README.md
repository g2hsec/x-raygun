# xraygun Burp Suite 전송 확장 (Montoya API)

Burp Proxy 를 지난 요청·응답 한 쌍을 xraygun 이벤트 스키마 `xraygun.flow/1` 의 `response` 이벤트로 바꿔 `xraygun serve` 의
`POST /api/flows` 로 배치 전송하는 Burp 확장. mitmproxy 애드온(`xraygun/proxy_addon.py`)과 같은 봉투·마스킹·본문 처리·전송 규칙을
Java 21 로 옮긴 구현이며, 같은 캡처를 두 구현에 넣으면 같은 이벤트가 나오는지 `tests/test_contrib_burp.py` 가 골든 사례 21건으로 확인.
기본 마스킹 수준은 `off`: 비밀번호·토큰·쿠키·개인정보가 원문 그대로 전송되므로 수집 주소는 루프백(또는 ssh -L 터널) 사용 권장 (8절).

적용 범위: 운영자 소유 앱과 운영자 소유 시험 기기(루팅·탈옥 기기 포함)를 대상으로 한 승인된 점검 전용. 확장은 관찰 전용이며
Proxy 처리기는 받은 메시지를 단일 인자 `continueWith` 로 그대로 돌려줌 (메시지·Burp 주석 변경, 차단, 가로채기 규칙 변경 없음).

## 1. 검증 상태

| 구분 | 내용 |
|---|---|
| 검증 완료 (개발 환경) | Gradle 8.14.3 + JDK 21 빌드, JUnit 시험 전체 통과, 골든 사례 21건(EUC-KR·ks_c_5601-1987·cp949·utf-16-le·latin-1·UTF-8 서로게이트 바이트 본문 포함)이 `proxy_addon.build_event` 출력과 동일 (Brotli 해제 포함), charset 해석이 Python 코덱과 동일 (이식 코덱 전부, euc_kr·cp949 의 모든 2바이트 쌍, `codecs.lookup` 이름 해석), 실제 xraygun 수집 서버(uvicorn 위의 `xraygun.server`, Bearer 토큰)로 골든 사례 전송 후 저장소 확인, `java -jar` 연결 시험 (토큰 일치 0, 불일치 1) |
| 실제 Burp 미검증 | Burp Suite 에 jar 를 불러온 동작 전부: Extensions 등록, 설정 탭 표시, Proxy 처리기 호출 순서·스레드, `messageId` 결합, `listenerInterface`·`sourceIpAddress` 값 형식, HTTP/2 메시지 표현, 압축·chunked 원문 표현, 언로드 처리. 개발 환경에는 Burp 가 없어 Montoya 인터페이스의 동적 가짜 객체로만 시험 |
| 실기기 미검증 | Android·iOS 실기기 앱 트래픽, 대용량 응답, 장시간 실행 중 메모리·지연 |

## 2. 요구 사항

- Burp Suite Professional 또는 Community Edition 2025 계열 (Montoya API 2025.12 기준 컴파일, Burp 내장 Java 21 런타임)
- 빌드: JDK 21, Gradle 8 계열 (8.14.3 에서 확인)
- 수집 측: `xraygun serve` 실행, 프로젝트 설정 `traffic.enabled: true`, 토큰을 쓰면 `traffic.ingest_token` (또는 서버 실행 셸의
  환경 변수 `XRAYGUN_INGEST_TOKEN`)

## 3. 빌드

```
cd contrib/burp-xraygun-forwarder
gradle test jar
```

- 산출물: `build/libs/xraygun-burp-forwarder-0.1.0.jar` (Brotli 해제기 `org.brotli:dec` 0.1.2 포함, Montoya API 는 Burp 가
  실행 시 제공하므로 미포함)
- 의존성: Maven Central 의 `net.portswigger.burp.extensions:montoya-api:2025.12`, `org.brotli:dec:0.1.2`, 시험용
  `org.junit:junit-bom:5.11.4`. `gradle.properties` 가 일시 오류(429·5xx·시간 초과) 재시도를 5회, 초기 대기 2초로 설정
- 원본 트리 밖 빌드: `gradle -Pxraygun.buildDir=/tmp/burp-build test jar`
- 골든 JSON 갱신 (출력 변경을 의도했을 때만): `gradle test -Dxraygun.updateGolden=true` 후 `tests/test_contrib_burp.py` 로
  애드온과의 동일성 재확인
- charset 자료 `src/main/resources/com/xraygun/burp/core/pycodecs.json` 은 생성 파일 (Python 3.13 codecs 의 별칭·1바이트 표·KS X 1001 표·
  EUC-KR 조합 순서열, Caido 플러그인 `src/pycodecs.js` 와 같은 자료): 저장소 루트에서 `python contrib/tools/gen_pycodecs.py` (검사만은 `--check`)

## 4. Burp 에 등록

1. Burp → Extensions → Installed → Add
2. Extension type `Java`, Extension file `build/libs/xraygun-burp-forwarder-0.1.0.jar` 선택 → Next
3. Output 탭에서 두 줄 확인: `xraygun 전송 시작 → http://127.0.0.1:8765/api/flows (세션 auto, 배치 20건·200ms, 마스킹 off, 토큰 …)`,
   `xraygun Burp 전송 확장 0.1.0 → 설정 출처: …, 대상: Proxy 트래픽`
4. 상단 `xraygun` 탭에서 설정 확인 후 `연결 시험`

헤드리스 Burp(설정 탭 등록 불가)에서는 Errors 탭에 `설정 화면 등록 실패 (…) → 설정 파일 <경로> 로 지정` 이 남고 전송은 그대로 동작.

## 5. 설정

키 이름·기본값·범위·오류 문구는 mitmproxy 애드온 옵션과 같음 (Burp 전용 키 2개 추가).

| 키 | 기본값 | 범위 | 설명 |
|---|---|---|---|
| `xraygun_url` | `http://127.0.0.1:8765/api/flows` | http·https 주소 | 수집 주소. 루프백 외 호스트면 경고 1회 (`수집 토큰 필수(traffic.allow_remote_ingest), 운영자 호스트의 ssh -L 터널 권장`) |
| `xraygun_token` | 비움 | 문자열 | Bearer 토큰. 비우면 환경 변수 `XRAYGUN_INGEST_TOKEN`. 줄바꿈·제어 문자·Latin-1 밖 문자(HTTP 머리 값으로 보낼 수 없는 문자)는 설정 오류 `xraygun_token 은 줄바꿈·제어 문자 없는 Latin-1 문자열 (현재 값: N자, M번째 문자 U+XXXX)` (토큰 값은 기록하지 않음). 환경 변수 값이 같은 문제면 전송 시 배치를 실패로 집계하고 Errors 탭에 `환경 변수 XRAYGUN_INGEST_TOKEN 은 … → 토큰 값 확인` (전송 스레드는 계속 동작, 값을 고치면 다음 배치부터 전송) |
| `xraygun_session` | `auto` | 문자열 | 캡처 세션 id (`auto`: 서버의 활성 세션) |
| `xraygun_body_limit` | 262144 | 0 이상 4194304 이하 | 메시지별 전송 본문 상한 바이트 (전체 본문의 크기·SHA-256 은 항상 전송) |
| `xraygun_mask_headers` | `true` | true·false | 자격증명 헤더 마스킹: `xraygun_mask_mode` 가 partial·full 일 때만 적용, false 면 헤더 원문 전송 |
| `xraygun_mask_mode` | `off` | off·partial·full | off: 원문 그대로 전송, partial: 비밀값을 가리되 JWT 는 헤더·클레임 유지 후 서명만, full: 비밀값 전체 |
| `xraygun_batch_size` | 20 | 1 이상 500 이하 | 배치당 이벤트 수 |
| `xraygun_batch_ms` | 200 | 10 이상 60000 이하 | 배치 최대 대기 ms |
| `xraygun_queue` | 10000 | 100 이상 1000000 이하 | 전송 대기열·연결 실패 보존 상한 (초과 이벤트 폐기) |
| `xraygun_scope_only` | `false` | true·false | Burp Target scope 안 요청만 전송 (Burp 전용) |
| `xraygun_enabled` | `true` | true·false | 전송 사용 (Burp 전용, false 면 캡처 중지, 대기 중 이벤트는 계속 전송) |

설정 출처 순서: 기본값 → Burp 환경 설정(설정 탭의 `적용` 값) → 설정 파일 (있으면 우선). 설정 파일 경로는 JVM 시스템 속성
`xraygun.burp.config` → 환경 변수 `XRAYGUN_BURP_CONFIG` → `$HOME/.xraygun/burp-forwarder.properties`
(Windows: `%USERPROFILE%\.xraygun\burp-forwarder.properties`), UTF-8 properties 형식. 알 수 없는 키는 무시하고 Errors 탭에 기록,
값 오류는 설정 파일을 빼고 다시 해석한 뒤 그래도 오류면 기본값 사용 (같은 문구로 기록).
이전 버전에서 `적용` 으로 저장한 `xraygun_mask_mode=full` 은 새 기본값보다 우선 → 원문 전송은 설정 탭에서 `off` 선택 후 `적용`.

```
# $HOME/.xraygun/burp-forwarder.properties
xraygun_url=http://127.0.0.1:8765/api/flows
xraygun_session=auto
xraygun_mask_mode=off
xraygun_scope_only=false
```

수집 토큰은 Burp 환경 설정에 저장하지 않음: 설정 탭의 토큰 입력값은 그 Burp 실행 동안만 쓰고, 지속 지정은 Burp 를 실행하는 셸의
환경 변수 `XRAYGUN_INGEST_TOKEN` 또는 설정 파일의 `xraygun_token` (파일 권한은 소유자 읽기 전용 권장).

## 6. xraygun serve 와 연결 확인

1. 수집 서버 실행: `xraygun serve` (프로젝트 `traffic.enabled: true`, 토큰 사용 시 `XRAYGUN_INGEST_TOKEN=<토큰> xraygun serve`)
2. Burp 없이 jar 단독 연결 시험 (Burp 를 실행할 호스트에서):

   ```
   XRAYGUN_INGEST_TOKEN=<토큰> java -jar build/libs/xraygun-burp-forwarder-0.1.0.jar --url http://127.0.0.1:8765/api/flows
   ```

   빈 배치 `{"schema": "xraygun.flow/1", "events": []}` 를 보내 응답을 해석 (저장소에 플로우를 남기지 않음).
   정상: `수집 서버 응답 확인 (인증 통과, 빈 배치 400 은 정상) → …` (종료 코드 0). 토큰 불일치: `수집 토큰 불일치(401) → …` (1),
   루프백 외 피어 거부 `수집 거부(403): …` (1), 경로 오류·트래픽 분석 비활성 `수집 경로 없음(404) → …` (1),
   서버 미실행 `연결 실패 (…) → xraygun serve 실행·수집 주소 확인` (2), 토큰에 줄바꿈 등 제어 문자 `환경 변수 XRAYGUN_INGEST_TOKEN 은 줄바꿈·제어 문자
   없는 Latin-1 문자열 (…) → 토큰 값 확인 …` (64, 전송하지 않음). Windows PowerShell 은 `$env:XRAYGUN_INGEST_TOKEN="<토큰>"` 후 실행.
   출력 문자 집합은 콘솔 인코딩이 한글을 표현하면 그대로(예: 한국어 Windows cp949), 표현하지 못하면(POSIX·C 로캘 등) UTF-8 →
   영문 Windows 콘솔은 `chcp 65001` 후 실행
3. Burp 등록 후 `xraygun` 탭의 `연결 시험` 단추: 같은 빈 배치 시험을 입력란 값으로 실행
4. 기기에서 앱을 조작한 뒤 `xraygun flows stats` 의 출처에 `Burp` 건수가 늘고 `xraygun flows list` 와 대시보드 `트래픽` 탭에 요청이 나오는지 확인.
   트래픽 탭에서 요청을 고르면 `받은 곳` 에 `burp` 로 표시
5. 확장 언로드 시 Output 탭 요약 줄: `xraygun 전송 종료: 전송 N건, 실패 N건, 폐기 N건, 서버 거부 N건`

Burp 와 xraygun 이 다른 호스트면 Burp 호스트에서 `ssh -L 8765:127.0.0.1:8765 <xraygun 호스트>` 터널 후 기본 주소 사용 권장.
원격 수집 주소를 직접 쓰면 서버의 `traffic.allow_remote_ingest: true` 와 토큰이 필요 (xraygun 서버 포트의 adb reverse 금지).

## 7. 이벤트 대응 (Montoya → xraygun.flow/1)

| 이벤트 필드 | Burp 값 |
|---|---|
| `event` | `response`: 응답이 기기로 돌아가기 직전 (`handleResponseToBeSent`, 가로채기·Match and replace 처리 뒤 실제 반환 응답) |
| `flow_id` | 캡처마다 무작위 UUID (Burp `messageId` 는 Burp 재시작 시 다시 시작하므로 `metadata.burp_message_id` 로만 전송) |
| `source` | `{"tool": "burp", "version": <Burp 버전 문자열>}` |
| `client.peername` | `[기기 IP, null]`: 요청 처리기의 `sourceIpAddress` (기기 포트는 Montoya 미노출), IPv6 는 축약형 (`::1`) |
| `client.port` | `null` (기기 소스 포트 미노출: Montoya 2025.12 `InterceptedRequest`·`InterceptedResponse` 의 연결 정보는 `listenerInterface()`·`sourceIpAddress()`·`destinationIpAddress()` 뿐, 소스 포트·리스너 모드 없음 → 소켓 소유자 UID 귀속 미적용, `mode` 미전송; 이후 Burp 버전의 노출 여부는 실제 Burp 미검증). `client`·`server` 사전은 애드온 `_conn` 과 같은 키·순서 (mitmproxy 프록시 모드 전용 `proxy_mode`·`mode` 없음 = 애드온의 프록시 모드 없는 연결과 같은 키 집합, 시험이 애드온 `_conn` 결과와 비교) |
| `client.sockname` | Proxy 리스너 `[주소, 포트]` (`listenerInterface`) → 서버의 `source.listener`. `traffic.proxy_listen` 과 같으면 귀속 신호 `listener`, 모든 인터페이스 리스너(`*:8080`)는 불일치 → 리스너를 기기가 접속하는 주소에 바인딩 권장. IPv6 리스너는 서버가 `[::1]:8080` 표기로 정규화하고 (호스트, 포트) 키로 비교해 `traffic.proxy_listen: "[::1]:8080"` 과 일치 (P14, 이전 `::1:8080` 불일치 해소; 실제 Burp 의 IPv6 `listenerInterface` 값 형식은 실제 Burp 미검증) |
| `client.tls`·`server.tls` | `HttpService.secure` |
| `server.peername`·`server.address` | `[HttpService.ipAddress, 포트]`·`[호스트, 포트]` |
| TLS 버전·암호군·SNI·ALPN·인증서 | `null` (Montoya 미노출) |
| `request` | `initiatingRequest` (요청 처리 뒤 서버로 보낸 형태), 절대 형식 요청 대상은 원점 형식으로 변환, `url` 의 IPv6 주소는 괄호 표기 |
| `http_version` | Burp `httpVersion` 그대로 (`HTTP/2` 는 서버가 같은 값으로 정규화) |
| 시각 (epoch 초) | 요청 수신 `handleRequestReceived` = `timestamp_created`·`request.timestamp_start`, 서버 전송 `handleRequestToBeSent` = `request.timestamp_end`, 응답 수신 `handleResponseReceived` = `response.timestamp_start`, 기기 반환 = `response.timestamp_end`. 확장 로드 전에 시작된 요청은 기기 반환 시각만 |
| `comment`·`metadata` | Burp 주석(notes) 앞 200자, `{"burp_message_id", "burp_listener"}` |
| `derived` | 애드온과 같은 JWT 파생 정보(서명값 제외)·토큰 쿼리 키·공개 API 키 형식 키, 적용한 마스킹 수준(`mask_mode`). 내용은 마스킹 수준과 무관하게 같음 |

## 8. 마스킹과 본문 (애드온과 같은 규칙)

- `off` (기본값): 헤더·URL·쿼리·본문을 가리지 않고 원문 그대로 전송, `derived` 블록은 `full` 과 같게 작성. 저장 형태는 서버의 `traffic.mask_mode`
  가 결정. 아래 헤더·URL·본문 마스킹 규칙은 `partial`·`full` 에만 적용
- 헤더: Authorization 류는 스킴 유지 후 비밀값 `<masked:N>`, Cookie 는 값만, Set-Cookie 는 속성 유지 후 값만, 이름이 자격증명을 뜻하는
  헤더는 값 전체, 그 밖의 헤더는 값 안의 JWT 와 URL(토큰 쿼리 키·프래그먼트 토큰·userinfo)
- URL: 토큰 쿼리 키(token·access_token·code·password 등) 값, 20자 이상 base64url 경로 구간, userinfo
- 본문: 자격증명 키(password·token·secret·otp·card 등)의 JSON·폼·multipart·XML 값, JWT (full 은 전체, partial 은 서명만,
  서명 없는 토큰은 그대로 = 서버의 alg=none 판정 근거). N 은 원문 길이 (코드 포인트 수)
- 개인정보 패턴·입력 마커는 서버가 수집 단계에서 다시 판정 (저장값은 서버의 `traffic.mask_mode` 적용)
- 본문 처리: Transfer-Encoding: chunked 원문 해제 (xraygun 가져오기와 같은 규칙) → Content-Encoding gzip·x-gzip·deflate(zlib 래퍼 다음
  raw)·br 해제를 출력 상한(본문 상한 + 4 KiB) 안에서만 수행 (압축 폭탄 차단, 상한 도달 시 truncated·size 미상·sha256 은 전송 바이트
  해시) → 바이너리 판정(Content-Type, NUL 바이트, 텍스트 형식, 출력 가능 비율) → 텍스트는 charset(없으면 BOM, UTF-8) 해석 후 마스킹 수준 적용,
  바이너리는 base64. 4 MiB 를 넘는 본문은 전체 SHA-256 후 앞부분만 보관 (대기열 메모리 상한)
- charset 해석 (`core/PyCodecs`, JDK 문자 집합 미사용): 애드온의 `codecs.lookup` 과 같은 이름 해석(대소문자·구두점 정규화, Python 별칭:
  `utf-16-le`·`latin-1`·`utf-8-sig`, `ks_c_5601-1987`·`ksc5601` → euc_kr, `uhc`·`ms949` → cp949 등)과 같은 해석 규칙(잘못된 바이트의 대체 문자 개수 포함,
  UTF-8 은 최대 부분열마다 U+FFFD 1자)으로 UTF-8·UTF-8-SIG·UTF-16·UTF-32 계열, Python 의 1바이트 표 코덱 73종, euc_kr(KS X 1001:1998 부속서 3 조합
  순서열 포함)·cp949 를 해석 → 한국어 키(계좌번호·비밀번호·주민)와 utf-16 본문의 값도 애드온과 같은 규칙 적용. URL 퍼센트 해석(`Py.unquote`)도 같은 UTF-8 규칙.
  이름은 있지만 해석 예외를 내는 코덱(base64·idna 등)은 애드온처럼 UTF-8, 알 수 없는 이름은 BOM 판정 후 UTF-8. 이식하지 않은 Python 코덱(일본어·중국어
  다중 바이트, ISO-2022, HZ, UTF-7, johab, unicode_escape 계열, Windows 전용 mbcs·oem)은 본문이 그 코덱에서도 원문 그대로 해석되는 ASCII 일 때만 같은
  텍스트, 아니면 본문 창 전체를 자리표시자 하나(`<masked:N>`, N = 본문 상한 이내 바이트 수, 자리표시자가 상한보다 길면 빈 문자열)로 전송. 해석 결과를
  보장할 수 없으므로 `off` 에서도 같음 (이 경우 본문 JWT 파생 정보 없음)
- Java 정규식의 반복 그룹 재귀를 피하려고 JSON 스칼라·폼 쌍·multipart 부분 일치는 손으로 구현 (긴 이스케이프 문자열에서도 스택 초과 없음)

## 9. 전송과 보존

- 배치 `{"schema": "xraygun.flow/1", "events": [...]}`: 8 KiB 초과 gzip, Content-Length 항상 포함, User-Agent
  `xraygun-burp-forwarder/0.1.0`, 토큰이 있으면 `Authorization: Bearer`
- 배치 분할: 서버 상한(500건·8 MiB) 이전에 전송 바이트 7 MiB·압축 전 30 MiB(서버 해제 상한 32 MiB) 기준으로 미리 분할, 413·429 응답은
  절반 분할, 단일 이벤트가 상한을 넘으면 본문 텍스트를 비우고 truncated 표시 (크기·해시 유지)
- 재시도: 408·425·429·500·502·503·504 는 배치당 3회 시도 (0.25·0.5초 대기), 그 밖의 4xx·5xx 는 실패로 계수하고 사유를 Errors 탭에 기록 (401 토큰,
  403 원격 피어, 404 경로). 요청 작성 단계 오류(JDK 의 머리 값 검사 등)는 연결 실패로 보존하지 않고 실패로 계수
  (`전송 요청 작성 실패(…) → 수집 주소·토큰 형식 확인`), 전송 경로의 예기치 않은 예외도 해당 배치만 실패로 계수하고 전송 스레드는 계속 동작
- 수집 서버 연결 실패: 이벤트를 폐기하지 않고 보존 대기열(`xraygun_queue` 건·128 MiB, 전송 대기열과 합산)에 두었다가
  1→2→5→10→30초 간격으로 재시도, 새 배치가 오면 직전 시도 후 2초만 지나도 재시도, 재연결 시 순서대로 전송. 상한 초과분만 폐기
- HTTP 클라이언트: JDK HttpClient, HTTP/1.1 고정, 프록시 미사용 (Burp 를 거치지 않음), 리다이렉트 미추종
- 언로드: 캡처 중지 후 남은 이벤트를 최대 5초 동안 전송 (Burp 화면 정지를 피하려고 애드온의 10초보다 짧음). 남은 건수는 요약 줄의
  `미전송 N건` → Proxy history 의 Save items XML 을 `xraygun flows import` 로 가져오기
- 프록시 데이터 경로: 처리기 스레드는 캡처(본문 해제·자르기 포함)만 하고 정규화·마스킹·전송은 전용 스레드가 담당

설정 탭 상태 줄(1초 간격): `캡처 N건 · 전송 N건 · 실패 N건 · 폐기 N건 · 서버 거부 N건 · 보존 N건 · 대기 N건`, 전송 중지 상태와
마지막 오류.

## 10. 제한 사항

- Proxy 도구 트래픽만 전송: Repeater·Intruder·Scanner 등 시험자가 만든 요청은 앱 증적이 아니므로 제외
- TLS 실패 이벤트(`tls_failed_client`) 없음: Burp 는 클라이언트 TLS 실패를 Montoya 로 노출하지 않음 → 피닝·CA 미신뢰 증적
  (NETWORK-04·05·06 의 flow.pinning)은 mitmproxy 애드온 경로 또는 수동 확인
- TLS 버전·암호군·SNI·인증서 정보 없음 → flow.tls 판정은 mitmproxy 경로
- WebSocket 메시지·비HTTP TCP 미전송 (WebSocket 핸드셰이크의 101 응답만 HTTP 플로우)
- Content-Encoding zstd 미해제 (JDK 해제기 없음, `decoded=false` 원문 base64; mitmproxy 애드온은 해제)
- 이식하지 않은 Python 코덱(일본어·중국어 다중 바이트 등, 8절)의 비ASCII 본문은 `off` 에서도 본문 전체를 자리표시자로 전송 (원문 증적이 필요하면 mitmproxy 애드온
  또는 Burp 저장 항목 XML 가져오기)
- 끝에 다른 바이트가 붙은 br 스트림: JDK 용 Brotli 해제기(`org.brotli:dec`)는 스트림 끝 뒤의 바이트를 확인하지 않아 해제 성공으로 처리, mitmproxy 의
  brotli 는 해제 실패(원문 유지) → 손상된 br 본문에서만 두 경로의 본문 서술자가 다름
- 기기 포트 미노출 → 포트 기반 소켓 소유자 UID 귀속 불가 (리스너·기기 IP·호스트 분류 귀속만)
- 시각은 Burp 처리 시점의 근사값 (네트워크 바이트 시각 아님)
- 실제 Burp·실기기 미검증 항목은 1절 표 참고

## 11. 시험

- Java: `gradle test` (골든 봉투, 수준 off 의 원문 전송과 `derived` 동일성, 마스킹·JWT, Python 표준 동작 이식, Python 코덱 charset 해석(`PyCodecsTest`), 본문 캡처, 전송기(토큰 형식 오류·전송
  예외 뒤 작업 스레드 유지 포함), 설정, jar 연결 시험, Montoya 가짜 객체로 처리기·확장 초기화·설정 탭, 실서버 전송은
  `-Pxraygun.sinkUrl=… -Pxraygun.sinkToken=…` 지정 시)
- Python (저장소 루트): `python -m pytest tests/test_contrib_burp.py tests/test_contrib_pycodecs.py` → 수집 계약·애드온 동일성·연결 키 집합·상수 동기화·
  표현 규칙·charset 자료 최신 여부, Gradle 과 Java 가 있으면 실제 xraygun 수집 서버(127.0.0.1:8927 이상 8929 이하 중 빈 포트)를 띄워 빌드·전송·저장
  확인하고 시험 클래스의 `ParityHarness` 로 Java charset·UTF-8·URL 해석을 Python 과 직접 비교

## 12. 라이선스와 출처

- 확장 코드: xraygun 과 같은 Apache License 2.0 (저장소의 `LICENSE`)
- URL·IP 주소 해석과 charset 자료(`Py.java`, `PyCodecs.java`, `pycodecs.json`): Python 표준 라이브러리에서 옮김, PSF License Version 2 → jar 안
  `META-INF/LICENSE-python.txt`
- Brotli 해제기 `org.brotli:dec` 0.1.2: MIT License, Copyright (c) 2009, 2010, 2013-2016 by the Brotli Authors → jar 안
  `META-INF/LICENSE-brotli.txt`
- Montoya API: PortSwigger 의 Burp Suite 라이선스 (컴파일 전용, jar 미포함)
