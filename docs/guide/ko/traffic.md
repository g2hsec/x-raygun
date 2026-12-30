# 트래픽과 프록시

앱의 통신을 mitmproxy, Burp Suite, Caido 로 받아 x-raygun 에 모으는 방법을 설명한다. 모은 요청으로 평문 통신, 인증서 검증, 피닝, 토큰과 개인정보 전송을 판정한다.

> - 점검 권한이 있는 앱과 기기에만 사용한다.
> - 기본 설정은 헤더, 쿠키, 본문을 원문으로 저장한다. 비밀번호와 개인정보가 증적 폴더에 남으므로 점검이 끝나면 지운다. 값을 가리려면 `traffic.mask_mode` 를 바꾼다([설정 파일](configuration.md)).
> - 이 장의 명령은 기기의 프록시와 인증서 설정을 바꾼다. 점검이 끝나면 [되돌린다](#점검이-끝난-뒤-되돌리기).

## 빠른 시작

`xraygun.yaml` 에서 트래픽 분석을 켠다. 기본값은 꺼짐이다. 나머지 키는 [설정 파일](configuration.md)에 있다.

```yaml
traffic:
  enabled: true
  proxy_tool: mitmproxy            # mitmproxy, burp, caido
  proxy_listen: 127.0.0.1:8080     # 프록시가 기다리는 주소
  transport: usb                   # usb, wifi, wireguard, manual
  first_party_hosts: ["*.example.com"]   # 앱 회사의 서버. 피닝 판정에 필요
```

### Android (mitmproxy, USB)

1. 프로젝트 폴더에서 서버를 켠다. `mitmdump` 가 없으면 먼저 [설치](install.md)한다.

   ```bash
   xraygun serve
   ```

2. 두 번째 터미널에서 x-raygun 애드온을 붙인 mitmproxy 실행 명령을 출력하고, `mitmdump 명령:` 뒤의 내용을 복사해 실행한다. 끝에 `-w capture.mitm` 을 붙이면 원본이 파일로도 남는다. 이 파일은 `mask_mode` 와 상관없이 원문이므로 점검이 끝나면 지운다.

   ```bash
   xraygun proxy addon-path
   ```

3. 세 번째 터미널에서 기기 프록시를 설정하고 캡처 세션을 시작한다. `none` 은 프록시 CA 를 아직 설치하지 않았다는 뜻이다.

   ```bash
   xraygun proxy set --usb 8080
   xraygun flows session start --ca-trust none --name step1
   ```

4. 앱을 사용하면서 대시보드의 `트래픽` 탭이나 `flows list` 로 요청을 확인한다. 세션을 끝내면 트래픽 항목을 다시 판정한다. `mitmdump` 를 끄기 전에 기기 프록시를 해제한다.

   ```bash
   xraygun flows list --limit 20
   xraygun flows session stop
   xraygun proxy clear
   ```

HTTPS 내용은 [프록시 CA](#프록시-ca)를 기기에 설치해야 보인다. 설치 상태마다 판정하는 항목이 다르므로 [캡처 세션과 점검 단계](#캡처-세션과-점검-단계)를 먼저 읽는다.

### iOS

iOS 는 명령으로 프록시와 CA 를 설정할 수 없다. 아래 명령이 PC 주소를 넣은 절차를 출력한다. 탈옥 기기를 USB 로 연결하는 방법도 함께 나온다.

```bash
xraygun proxy guide --ios
```

1. `xraygun serve` 로 서버를 켠다. `xraygun proxy addon-path --listen-host 192.168.0.10` 처럼 PC 의 LAN 주소를 넣어 만든 `mitmdump` 명령을 실행한다. `traffic.proxy_listen` 에 이 주소를 적어 두면 옵션을 생략할 수 있다.
2. 설정 > Wi-Fi > (i) > 프록시 구성 > 수동에 PC 주소와 포트를 넣는다. 이 Wi-Fi 에만 적용되고 셀룰러에는 적용되지 않는다.
3. CA 없이 판정하는 NETWORK-04 를 점검하려면 여기서 `--ca-trust none` 세션으로 먼저 앱을 사용한다. 그다음 Safari 로 CA 를 내려받는다. mitmproxy 는 `http://mitm.it`, Burp 는 `http://burpsuite`, Caido 는 `http://<호스트>:8080/ca.crt` 이다.
4. 설정 > 일반 > VPN 및 기기 관리에서 설치한다.
5. 설정 > 일반 > 정보 > 인증서 신뢰 설정에서 전체 신뢰를 켠다.
6. 신뢰 상태를 적어 세션을 시작한다. 켜 둔 세션이 있으면 먼저 끝낸다. iOS 에서는 `--ca-trust auto` 를 쓸 수 없다.

   ```bash
   xraygun flows session start --ca-trust system
   ```

## 캡처 세션과 점검 단계

캡처 세션은 같은 조건에서 받은 요청의 묶음이다. 프록시 CA 를 설치한 상태에 따라 판정하는 항목이 다르므로 단계마다 세션을 하나씩 만든다. 지금 세션을 끝내고, 기기의 CA 를 바꾸고, 새 세션을 시작하는 순서로 넘어간다. 앞 단계의 판정은 남는다.

| 단계 | 기기 상태 | 세션 시작 옵션 | 판정하는 항목 |
|---|---|---|---|
| 1 | 프록시 CA 없음 | `--ca-trust none` | NETWORK-04 서버 인증서 검증 |
| 2 | 사용자 저장소에 설치 (Android) | `--ca-trust user` | NETWORK-05 사용자 설치 CA 신뢰 |
| 3 | 시스템 저장소에 설치, iOS 는 전체 신뢰 | `--ca-trust system` | NETWORK-06 피닝 |
| 4 | 피닝 우회 스크립트 적용 | 3단계와 같음 | 피닝 판정은 보류, 통신 내용만 분석 |
| TLS | 3단계와 같고, 프록시가 TLS 1.0 도 받도록 변경 | `--tls-floor-lowered` 추가 | NETWORK-03 약한 TLS |

1, 2, 3단계에서 앱 회사 서버의 HTTPS 요청이 복호화만 되면 그 항목은 `취약` 이다. 연결 실패만 관측되면 앱이 프록시 인증서를 거부했다는 근거가 된다. 둘이 섞이거나 실패 원인이 분명하지 않으면 `확인필요` 로 남는다. 자세한 규칙은 [SPEC 13.13](../../SPEC.md#1313-flow-플러그인-의미론-xraygunchecksflowpy-호스트-측-플랫폼-양쪽)에 있다.

세션 시작과 종료, 표시, 파일 가져오기는 대시보드의 `트래픽` 탭에서도 할 수 있다.

```bash
xraygun flows session status                      # 활성 세션과 지난 세션
xraygun flows session stop                        # 세션을 끝내고 판정
xraygun flows session start --ca-trust auto       # CA 상태를 확인해 다음 단계 시작
xraygun flows session update --ca-trust system    # 활성 세션에 CA 상태 기록
xraygun flows session resume cap-20261113-140102  # 활성 세션이 없을 때 지난 세션 이어 쓰기
```

- 한 번에 세션 하나만 활성 상태가 된다. 직접 시작한 세션이 있으면 먼저 `stop` 한다.
- 서버를 켜면 `자동 시작` 세션이 열린다. 이 세션은 CA 상태를 모르므로 피닝 항목이 `확인필요` 에 머문다. 직접 세션을 시작하면 자동 세션을 끝내고 바꾼다.
- `stop` 뒤에는 서버를 다시 켤 때까지 자동 세션이 열리지 않는다. 그동안 받은 요청은 양호나 취약의 근거로 쓰지 않으므로 다음 세션을 바로 시작한다.
- `--ca-trust auto` 는 Android 기기에서 CA 를 확인해 상태와 CA 지문을 함께 기록한다. 지문이 없으면 연결 실패가 CA 가 없어서인지 구분하지 못할 수 있으므로 2, 3단계에서는 `auto` 를 권장한다. 루트 권한이 없어 `unknown` 이 되면 상태를 직접 지정한다.
- `update` 는 CA 상태를 모르고 시작한 세션에 쓴다. 이미 상태가 있는 세션을 다른 상태로 바꾸면 앞에서 받은 요청은 피닝 판정에서 빠진다.
- `resume` 에 ID 를 생략하면 최근에 끝난 세션의 ID 를 알려 준다.

| 옵션 | 뜻 |
|---|---|
| `--ca-trust` | `auto`, `none`, `user`, `system`, `unknown` |
| `--transport` | `usb`, `wifi`, `wireguard`, `manual` |
| `--tls-floor-lowered` | 프록시의 최소 TLS 버전을 낮춘 세션 |
| `--tweak` | 기기 전역의 신뢰 설정을 바꾼 도구. `ssl-kill-switch`, `trust-user-certs-module` 또는 자유 문자열. 앞의 두 값이 있는 세션의 복호화 내용은 피닝 근거에서 제외 |
| `--name`, `--note` | 세션 이름과 메모 |
| `--retag` | `update --ca-trust` 와 함께 사용. 다른 CA 상태로 받은 요청도 새 값으로 변경. 처음에 상태를 잘못 적었을 때만 사용 |

TLS 단계는 `mitmdump` 를 끄고 아래 첫 명령이 출력하는 명령으로 다시 실행한 뒤 새 세션을 시작한다. 앱이 프록시 CA 를 신뢰해야 연결이 맺어져 TLS 버전이 기록된다.

```bash
xraygun proxy addon-path --phase tls-floor
xraygun flows session start --ca-trust auto --tls-floor-lowered
```

개인정보 동의 화면에서 동의한 때와 점검 단계를 시각으로 남길 수 있다. `consent` 표시보다 먼저 분석·광고 서버에 접속했는지 확인할 때 쓴다. 남긴 표시는 지울 수 없다.

```bash
xraygun flows mark consent --label agree
xraygun flows mark phase --label login
```

`--at` 에 ISO 형식의 시각을 적으면 지난 시점에 표시를 남긴다. 생략하면 지금 시각이다.

## 요청 보기

```bash
xraygun flows list --host "*.example.com" --kind http --limit 20
xraygun flows show f-0217d9ea2b87 --body
xraygun flows hosts
xraygun flows stats
xraygun flows watch
xraygun flows pin f-0217d9ea2b87 --item AUTH-02 --note "token request"
xraygun flows unpin f-0217d9ea2b87 --item AUTH-02
```

| 명령 | 하는 일 |
|---|---|
| `list` | 요청 목록. 기본 50건, 최대 500건 |
| `show ID` | 요청 하나의 헤더와 판정 근거. `--body` 는 저장한 본문 전체 |
| `hosts` | 서버별 요청 수, 복호화 수, 연결 실패 수, 최초와 최근 시각 |
| `stats` | 전체 통계와 출처별 건수 |
| `watch` | 새 요청을 한 줄씩 출력. `--timeout SEC` 로 종료 시간 지정 |
| `pin`, `unpin` | 요청을 점검 항목의 증적으로 지정, 해제 |

`list` 는 `--session ID`, `--host`, `--kind`(`http`, `websocket`, `tls_failed`, `tls_ok`, `tcp`), `--tag`, `--attr-min`, `--since`, `--until`, `--q`(호스트와 경로 일부)로 좁힌다. 세션 밖의 요청은 `--session unsessioned` 로 본다. 시각은 ISO 8601 이나 epoch 초로 적는다.

이 명령들은 실행 중인 서버에 묻는다. 서버 주소가 `http://127.0.0.1:8765` 가 아니면 `--server URL` 을 붙인다. `watch` 를 뺀 명령은 `--json` 을 지원한다.

```
$ xraygun flows list --limit 4
플로우 (총 30건)
 ID               시각       종류       메서드   호스트                경로      상태   TLS       귀속   플래그             세션
 f-0217d9ea2b87   11:12:06   TCP        -        telemetry.demo.test   -         -      -         높음   cleartext          cap-demo
 f-7d00c7c30f23   11:12:06   TLS 협상   -        legacy.demo.test      -         -      TLSv1     높음   tls_legacy         cap-demo
 f-f8bd6d2ef5f0   11:12:06   TLS 협상   -        api.demo.test         -         -      TLSv1.3   높음   -                  cap-demo
 f-d0b17082e280   11:12:06   TLS 실패   -        pinned.demo.test      -         실패   TLSv1.3   높음   handshake_failed   cap-demo
플로우 4/30건 표시
```

`TLS 실패` 는 앱과 프록시의 TLS 연결이 실패한 것이며, 앱이 프록시 인증서를 거부하면 이렇게 나온다. `귀속` 은 대상 앱이 보낸 요청일 가능성이다.

### 대상 앱이 보낸 요청인지 확인

프록시에는 다른 앱과 운영체제의 통신도 들어온다. 도구는 요청마다 귀속 수준을 정하고, 점수가 `traffic.min_attribution`(기본 0.6)보다 낮은 요청은 양호나 취약의 근거로 쓰지 않는다.

| 수준 | 점수 | 뜻 |
|---|---|---|
| `확정` | 1.0 | 연결의 소유자가 대상 앱 |
| `높음` | 0.8 | 세션 안에서 앱 회사 서버로 보낸 요청, 또는 후킹에서 본 접속과 일치 |
| `중간` | 0.6 | 세션 안의 그 밖의 요청 |
| `낮음` | 0.4 | 세션 밖의 요청 등 |
| `제외` | 0.1 | 운영체제나 다른 앱의 통신 |

아래 근거가 있으면 수준이 올라간다. 근거는 `트래픽` 탭에서 요청을 고르면 나오는 `보낸 앱` 이나 `xraygun flows show ID --json` 에서 확인한다.

| 근거 | 올라가는 수준 | 조건 |
|---|---|---|
| 소켓 소유자 UID | `확정`, 다른 앱과 UID 를 공유하면 `높음` | Android 에서 mitmproxy 애드온과 Wi-Fi 나 WireGuard 전송을 쓸 때. 기기에 따라 `adb root` 나 `su` 필요. USB 전송에는 적용되지 않음 |
| WireGuard 앱별 터널 | `확정` | Android. `transport: wireguard` 이고 WireGuard 앱의 Included Applications 와 `traffic.wireguard_apps` 에 대상 앱 하나만 지정 |
| 후킹에서 본 접속 | `높음` | `network_apis_android` 나 `network_apis_ios` 스크립트가 본 호스트, 포트와 같고 시각 차이가 2초 이내 |

세션 밖의 요청과 소켓 소유자가 다른 앱인 요청은 수준을 올리지 않는다. 늦게 찾은 근거는 목록을 다시 조회하면 보인다. 이 근거들의 실기기 동작은 아직 모두 확인하지 못했다([보안과 한계](security.md)). 계산 방법은 [SPEC 13.12](../../SPEC.md#1312-플로우-서비스-xraygunflowsservicepy-수집가져오기분류귀속트리거)에 있다.

## 저장한 파일 가져오기

프록시 도구에서 내보낸 파일을 가져온다. 서버가 켜져 있으면 그대로, 꺼져 있으면 `-p` 로 프로젝트를 지정한다.

```bash
xraygun flows import capture.har
xraygun flows import burp_items.xml --session cap-20261113-140102
xraygun flows import capture.har -p xraygun.yaml
```

| 형식 (`--kind`) | 만드는 방법 |
|---|---|
| `har` | mitmproxy, Chrome, Firefox, Fiddler 등의 HAR 1.2. 크기 상한은 `traffic.import_max_mb`(기본 64MB) |
| `burp_xml` | Burp 의 Proxy > HTTP history 에서 항목 선택 > Save items. base64 권장 |
| `burp_log` | Burp 프로젝트 로깅 텍스트. 실험 기능이며 요청과 응답을 순서로 짝지으므로 확인 필요. 응답 파일은 `--responses` |
| `caido_json`, `caido_csv` | Caido 내보내기 |
| `mitm` | mitmproxy 플로우 파일. 서버 환경에 mitmproxy 필요 |

- `--kind` 를 생략하면 확장자와 내용으로 판별한다.
- 서버로 가져올 때는 프로젝트 폴더, 증적 폴더, `traffic.import_dirs` 안의 파일만 읽는다. `-p` 는 위치 제한이 없지만 그 프로젝트의 서버가 켜져 있으면 거부한다.
- `--session` 이 없으면 요청 시각이 들어가는 세션에 넣고, 그런 세션이 없으면 세션 없이 보관한다. 세션 없이 가져온 파일은 `--session ID` 로 다시 가져오면 그 세션에 들어간다.
- 내용이 같은 파일은 건너뛴다. `--force` 는 다시 읽지만 요청 수가 중복으로 늘 수 있다.
- 받아들인 요청 없이 거부된 요청만 있는 파일이 있으면 종료 코드가 2 이다.
- `traffic.watch_dir` 폴더에 둔 파일은 3초 동안 바뀌지 않으면 자동으로 가져온다.

`.mitm` 파일을 바로 읽으려면 Python 3.12 이상에서 `pip install -e '.[traffic]'` 이 필요하다. 그 밖의 환경에서는 켜져 있는 서버로 파일을 재생한다. `ADDON_PATH` 에는 `xraygun proxy addon-path` 의 첫 줄에 나오는 경로를 넣는다.

```bash
mitmdump -nr capture.mitm -s ADDON_PATH --set xraygun_url=http://127.0.0.1:8765/api/flows
```

## 기기 프록시

Android 기기의 전역 HTTP 프록시를 adb 로 바꾼다. iOS 프로젝트에서 `status` 와 `guide` 는 수동 절차를 출력하고, 기기를 바꾸는 명령은 거부한다.

```bash
xraygun proxy set --usb 8080             # USB
xraygun proxy set 192.168.0.10:8080      # Wi-Fi, PC 의 LAN 주소
xraygun proxy status                     # 현재 설정과 접속 확인
xraygun proxy probe                      # 기기에서 프록시까지 접속 확인
xraygun proxy clear                      # 프록시 해제
xraygun proxy restore                    # 도구가 바꾸기 전 값으로 복구
xraygun proxy guide --tool burp          # 전송과 CA 설정 안내, PC 의 LAN 주소
```

프로젝트 파일이 현재 폴더의 `xraygun.yaml` 이 아니면 `proxy`, `ca` 명령과 `flows session start --ca-trust auto` 에 `-p FILE` 을 붙인다. `ca hash` 는 프로젝트를 쓰지 않는다. 기기 없이 `--demo` 로 출력을 볼 수 있다.

| 전송 | 설정 |
|---|---|
| `usb` | `proxy set --usb` 가 `adb reverse` 를 등록하고 기기 프록시를 `127.0.0.1` 로 지정. 프록시는 PC 의 `127.0.0.1` 에서만 받아도 됨 |
| `wifi` | 프록시를 PC 의 LAN 주소에서 실행하고 `proxy set` 에 같은 주소를 지정. 호스트에는 영문자, 숫자, `-`, `.` 만 사용(IPv6 주소 불가) |
| `wireguard` | mitmproxy 전용. Flutter, 자체 소켓, QUIC 처럼 시스템 프록시를 쓰지 않는 앱에 사용. `proxy set` 대신, `addon-path` 가 만든 명령을 실행할 때 나오는 클라이언트 설정을 기기의 WireGuard 앱에 넣고 터널을 켬 |
| `manual` | 직접 설정 |

- `proxy set` 이 끝나도 설정은 기기에 남는다. 이 상태에서 프록시를 끄면 기기의 인터넷이 끊기므로 먼저 `proxy clear` 를 실행한다. `proxy set` 실행 중에 Ctrl-C 를 누르면 이전 값으로 되돌린다.
- `proxy set` 은 바꾸기 전 값을 증적 폴더의 `flows/device_state.json` 에 먼저 기록한다. 도중에 멈췄으면 `proxy restore` 로 되돌린다.
- `adb reverse` 는 프록시 포트에만 쓴다. x-raygun 서버 포트(8765)를 연결하면 기기의 모든 앱이 서버의 제어 API 를 호출할 수 있다.

`proxy set`, `status`, `probe` 는 접속 결과를 함께 알려 준다.

| 결과 | 할 일 |
|---|---|
| `HTTP 응답 수신` | 정상 |
| `연결 거부` | USB 이면 `proxy set --usb` 를 다시 실행. Wi-Fi 이면 프록시가 켜져 있는지, 주소와 포트가 맞는지 확인 |
| `프록시 응답 없음` | 연결은 됐지만 HTTP 응답이 없음. PC 의 프록시가 켜져 있고 같은 포트를 쓰는지 확인 |
| `시간 초과` | Wi-Fi 의 기기 간 통신 차단이나 PC 방화벽 확인. USB 전송으로 변경 |
| `경로 없음` | PC 와 기기가 같은 네트워크인지 확인 |
| `Request destination unknown` | mitmproxy 가 일반 모드로 투명 프록시 요청을 받음. WireGuard 모드나 Burp, Caido 의 invisible proxying 사용 |

## 프록시 CA

아래 명령은 Android 용이며 `ca hash` 는 기기 없이 쓴다. iOS 는 [iOS 신뢰 저장소 확인](#ios-신뢰-저장소-확인)을 본다.

```bash
xraygun ca hash "$HOME/.mitmproxy/mitmproxy-ca-cert.pem"   # CA 파일 정보
xraygun ca check                         # 기기의 설치 상태
xraygun ca push                          # 기기에 CA 파일 복사
xraygun ca install --dry-run             # 시스템 저장소 설치 내용 미리 보기, 토큰 발급
xraygun ca install --confirm TOKEN       # 토큰으로 설치
xraygun ca uninstall                     # 시스템 저장소 설치 해제
```

CA 파일은 `--file`, `traffic.ca_file`, mitmproxy 기본 경로 순으로 찾는다. mitmproxy 기본 경로는 홈 폴더의 `.mitmproxy/mitmproxy-ca-cert.pem` 이고 `proxy_tool: mitmproxy` 일 때만 쓴다. 이 파일은 `mitmdump` 를 처음 실행할 때 만들어진다. Burp 는 내보낸 `cacert.der`, Caido 는 `ca.crt` 를 지정한다.

### 사용자 저장소에 설치 (Android)

1. `xraygun ca push` 로 `Download/mitmproxy-ca.cer` 를 복사한다. 파일 이름의 앞부분은 프록시 도구 이름이다.
2. 기기에서 설정 > 보안 > 암호화 및 사용자 인증 정보 > 인증서 설치 > CA 인증서를 열고 이 파일을 고른다. 메뉴 이름은 기기마다 다를 수 있다.

`targetSdk` 가 24 이상인 앱은 사용자 저장소의 CA 를 기본으로 신뢰하지 않는다. 앱이 허용했거나 debuggable 빌드일 때만 복호화된다.

### 시스템 저장소에 설치 (Android, 루트 필요)

```
$ xraygun ca install --dry-run
사전 조건: 루트 셸 확인 (su -c), SDK 33, zygote pid 300
주입 방식: tmpfs 섀도 마운트 + 마운트 네임스페이스 bind (디스크 /system 미수정)
시스템 CA 주입(tmpfs)은 재부팅 시 소멸 → 재부팅 후 재실행 필요
확인 토큰: bedcf652 (10분 유효) → xraygun ca install --confirm bedcf652
주입 스크립트 (기기에서 su 로 실행 예정, 아직 미실행):
...
```

`--dry-run` 은 기기를 바꾸지 않고 실행할 스크립트, 사전 조건, 되돌리는 방법을 보여 준다. 내용을 확인한 뒤 토큰으로 설치한다.

- 토큰은 같은 CA 파일과 같은 기기에만 쓸 수 있고 10분 뒤 만료된다. 스크립트를 기기에 보내면 결과와 상관없이 폐기되므로 실패하면 `--dry-run` 부터 다시 한다.
- `/system` 디스크를 고치지 않고 메모리 파일 시스템을 덮어씌운다. 재부팅하면 사라진다. 계속 쓰려면 Magisk 나 KernelSU 모듈을 직접 설치한다.
- 설치가 도중에 실패하면 기기 전체의 HTTPS 연결이 끊길 수 있어 스크립트가 스스로 해제한다. 문제가 남으면 `xraygun ca uninstall` 을 실행하거나 재부팅한다.
- 제조사의 SELinux 설정이나 `su` 구현에 따라 실패할 수 있다. 실행 기록은 증적 폴더의 `flows/ca_install_<시각>.log` 에 남는다.
- CA 가 아닌 인증서는 거부한다. 개인 키가 함께 든 파일은 인증서만 기기로 보낸다.
- 성공하면 활성 캡처 세션의 CA 상태를 `system` 으로 바꾼다. 앞 단계의 세션이 바뀌지 않게 설치 전에 `flows session stop` 을 실행한다.

### 설치 상태 확인

`ca check` 는 기기에서 CA 지문을 비교해 상태를 정한다.

| 결과 | 뜻 |
|---|---|
| `system` | 시스템 저장소에 같은 CA 가 있고 앱에도 적용됨 |
| `user` | 사용자 저장소에만 있음 |
| `none` | 두 저장소를 모두 확인했고 없음 |
| `unknown` | 확인하지 못함. 사용자 저장소를 읽으려면 루트 권한 필요 |

`동일 해시의 다른 인증서 존재` 가 나오면 프록시 CA 를 다시 만든 뒤 예전 CA 가 기기에 남은 것인지 확인한다. Android 의 `ca check` 는 결과를 세션에 기록하지 않는다. 기록하려면 `xraygun flows session update --ca-trust auto` 를 실행한다.

### iOS 신뢰 저장소 확인

탈옥 기기의 신뢰 저장소(`TrustStore.sqlite3`)를 읽어 CA 가 전체 신뢰 상태인지 확인한다. 기기의 파일은 바꾸지 않는다. 옵션 없이 `xraygun ca check` 를 실행하면 수동 절차를 출력한다.

```bash
xraygun ca check --ssh root@192.168.0.20
xraygun ca check --ssh root@127.0.0.1:2222 --ssh-key ~/.ssh/id_ed25519
xraygun ca check --db TrustStore.sqlite3
```

- `--ssh` 는 공개 키 인증만 쓴다. 처음 쓰는 기기는 `ssh root@192.168.0.20` 으로 한 번 접속해 호스트 키를 등록한다. 기본 사용자는 `root`, 포트는 22 이다. 사용자는 `--ssh-user` 로도 정할 수 있다. USB 로 연결하려면 `iproxy 2222 22` 를 켜고 `127.0.0.1:2222` 를 지정한다.
- `--db` 는 백업이나 파일 시스템 덤프에서 꺼낸 파일을 읽는다. 원본은 바꾸지 않으며 같은 폴더의 `-wal`, `-journal` 파일도 함께 읽는다.
- `등록·전체 신뢰` 는 `system`, `미등록` 과 `등록·전체 신뢰 아님` 은 `none` 이다. 조건부 신뢰처럼 정할 수 없는 경우는 `unknown` 이며 세션에 기록하지 않는다.
- 판정이 정해지면 활성 세션에 기록할지 묻는다. 스크립트에서는 `--yes` 로 바로 기록한다. `--json` 은 묻지 않는다.
- 실제 iPhone 에서는 아직 확인하지 못했다. 읽기에 실패하면 기기의 인증서 신뢰 설정 화면을 확인하고 `xraygun flows session update --ca-trust system` 이나 `none` 으로 직접 기록한다.

## mitmproxy 애드온

`xraygun proxy addon-path` 가 프로젝트 설정에 맞춘 `mitmdump` 명령을 출력한다. 애드온은 받은 통신을 실행 중인 서버로 보낸다. 세 도구 가운데 mitmproxy 만 TLS 연결 실패, TLS 버전, WebSocket, HTTP 가 아닌 TCP 연결까지 전달하므로 피닝과 TLS 항목을 판정하려면 mitmproxy 를 쓴다.

`traffic.ingest_token` 을 설정했으면 mitmproxy 를 실행할 터미널에 같은 값을 환경 변수로 넣는다. 명령줄에 적으면 프로세스 목록에 보인다.

```bash
export XRAYGUN_INGEST_TOKEN='YOUR_TOKEN'   # 16자 이상
```

PowerShell 은 `$env:XRAYGUN_INGEST_TOKEN='...'`, cmd 는 `set XRAYGUN_INGEST_TOKEN=...` 을 쓴다.

| 애드온 옵션 (`--set`) | 기본값 | 뜻 |
|---|---|---|
| `xraygun_url` | `http://127.0.0.1:8765/api/flows` | 서버의 수신 주소 |
| `xraygun_token` | 비움 | 토큰. 비우면 환경 변수 `XRAYGUN_INGEST_TOKEN` 사용 |
| `xraygun_session` | `auto` | 캡처 세션 ID. `auto` 는 활성 세션 |
| `xraygun_body_limit` | `262144` | 보내는 본문의 최대 바이트. 전체 크기와 SHA-256 은 항상 전송 |
| `xraygun_mask_mode` | `off` | `off` 는 원문, `partial` 은 JWT 의 헤더와 클레임을 남기고 가림, `full` 은 민감한 값 전체를 가림. `traffic.mask_mode` 와 맞춤 |
| `xraygun_mask_headers` | `true` | `partial`, `full` 일 때 인증 헤더와 쿠키 값을 가림 |
| `xraygun_batch_size`, `xraygun_batch_ms` | `20`, `200` | 한 번에 보내는 건수와 최대 대기 시간(ms) |
| `xraygun_queue` | `10000` | 대기열의 최대 건수. 크기 상한은 128MiB |
| `xraygun_events` | 전체 | 보낼 이벤트. `response`, `error`, `websocket_message`, `tls_failed_client`, `tls_established_client`, `tcp_end`, `tcp_error` |
| `xraygun_insecure_env_proxy` | `false` | 서버로 보낼 때 PC 의 `HTTPS_PROXY` 환경 변수 사용 |

서버가 꺼져 있으면 요청을 대기열에 보관했다가 다시 연결되면 순서대로 보낸다. 상한을 넘은 요청은 버린다. mitmproxy 를 끌 때 `미전송 N건` 이 나오면 `-w` 로 저장한 파일을 `xraygun flows import` 로 가져온다.

mitmproxy 를 다른 PC 에서 실행하면 그 PC 에서 [SSH 터널](security.md#다른-pc-에서-접속)을 연다. 애드온의 기본 주소를 그대로 쓸 수 있다.

## Burp Suite 와 Caido

파일로 내보내 가져오거나 `contrib/` 의 확장으로 실시간 전송한다. 확장은 통신을 바꾸지 않고 읽기만 한다. 두 확장은 개발 환경에서만 시험했고 실제 Burp Suite, Caido 에서는 아직 확인하지 못했다.

| 구분 | Burp Suite 확장 | Caido 플러그인 |
|---|---|---|
| 필요한 것 | JDK 21, Gradle 8 | Node.js 20.6 이상 |
| 만들어지는 파일 | `build/libs/xraygun-burp-forwarder-0.1.0.jar` | `dist/plugin_package.zip` |
| 설치 | Extensions > Installed > Add, 종류는 Java | Plugins 화면에서 패키지 설치 |
| 설정 | Burp 의 `xraygun` 탭 또는 설정 파일. 키 이름은 애드온 옵션과 같음 | Caido 의 Environment 화면에 `XRAYGUN_URL`, `XRAYGUN_SESSION` 등 |
| 토큰 | Burp 를 실행하는 환경의 `XRAYGUN_INGEST_TOKEN`. `xraygun` 탭에 넣은 값은 Burp 를 끄면 사라짐 | Caido 변수 `XRAYGUN_INGEST_TOKEN`. 비밀 변수 권장 |
| 전송 범위 | Proxy 를 지난 요청과 응답. `xraygun_scope_only` 로 Target scope 안만 | 프록시를 지난 요청과 응답. `XRAYGUN_IN_SCOPE_ONLY` 로 범위 안만 |
| 전체 설명 | [Burp 확장 README](../../../contrib/burp-xraygun-forwarder/README.md) | [Caido 플러그인 README](../../../contrib/caido-xraygun-forwarder/README.md) |

### 빌드와 연결

1. 저장소 폴더에서 쓸 확장을 만든다. Burp 확장은 다음과 같다.

   ```bash
   cd contrib/burp-xraygun-forwarder
   gradle test jar
   ```

   Caido 플러그인은 다음과 같다.

   ```bash
   cd contrib/caido-xraygun-forwarder
   node build.mjs
   ```

2. `traffic.enabled: true` 인 프로젝트로 `xraygun serve` 를 실행한다. 토큰을 쓰면 서버와 프록시 도구에 같은 값을 넣는다.
3. Burp 확장은 설치 전에 서버 연결을 시험할 수 있다. 종료 코드 0 은 정상, 1 은 거부(토큰이나 주소 오류), 2 는 연결 실패이다.

   ```bash
   java -jar build/libs/xraygun-burp-forwarder-0.1.0.jar --url http://127.0.0.1:8765/api/flows
   ```

4. 확장을 설치하고 `xraygun 전송 시작` 이 나오는지 확인한다. Burp 는 확장의 Output 탭, Caido 는 백엔드 로그에 나온다.
5. 기기 프록시와 CA 를 설정하고 캡처 세션을 시작한 뒤 앱을 사용한다.
6. `xraygun flows stats` 의 `출처` 에 `Burp` 나 `Caido` 건수가 늘어나는지 확인한다.

### 확장의 제한

- TLS 연결 실패, TLS 버전, WebSocket 메시지, HTTP 가 아닌 TCP 는 전달하지 않는다. NETWORK-03 의 TLS 버전과 NETWORK-04, 05, 06 의 연결 실패 근거는 mitmproxy 로 모은다.
- 기기의 포트를 알 수 없어 소켓 소유자 UID 근거는 적용되지 않는다. 프록시 주소를 귀속 근거로 쓰려면 Burp 는 기기가 접속하는 주소 하나에서 받게 하고 Caido 는 `XRAYGUN_LISTENER` 를 `traffic.proxy_listen` 과 같게 둔다.
- 일본어, 중국어 등 일부 문자 집합의 본문은 `off` 에서도 `<masked:N>` 으로 바뀐다. 원문이 필요하면 mitmproxy 를 쓰거나 파일로 내보내 가져온다.
- Caido 를 끄거나 플러그인을 끄면 아직 보내지 못한 요청이 사라진다. 서버가 꺼져 있던 동안의 요청은 Caido 에서 내보내 `xraygun flows import FILE --kind caido_json` 으로 채운다.

## 점검이 끝난 뒤 되돌리기

```bash
xraygun flows session stop
xraygun proxy clear
xraygun ca uninstall
```

- 원래 쓰던 프록시가 있던 기기는 `proxy clear` 대신 `xraygun proxy restore` 를 쓴다.
- `ca uninstall` 은 시스템 저장소에 설치했을 때만 필요하다. 실행한 뒤에는 앱을 다시 시작한다. 마운트가 남았다고 나오면 기기를 재부팅한다.
- 사용자 저장소의 CA 는 설정 > 보안 > 신뢰할 수 있는 자격증명 > 사용자에서 직접 지운다.
- `ca push` 가 복사한 `Download/mitmproxy-ca.cer` 와 `/data/local/tmp/<해시>.0` 은 기기에 남는다. 지우는 명령은 [기기 준비](devices.md#점검-뒤-되돌리기)에 있다.
- iPhone 은 Wi-Fi 프록시를 끄고 설치한 프로파일을 지운다. WireGuard 를 쓴 기기는 터널을 끄고 삭제한다.

## 문제 해결

| 증상 | 할 일 |
|---|---|
| `트래픽` 탭이나 `flows` 명령이 비활성 | `xraygun.yaml` 의 `traffic.enabled: true` 확인 후 서버 재시작 |
| 요청이 하나도 없음 | `xraygun proxy status` 로 기기 설정과 접속 확인, `mitmdump` 가 애드온과 함께 실행 중인지 확인 |
| 연결을 바꾼 뒤 요청이 끊김 | USB 재연결이나 `adb root` 뒤에는 `adb reverse` 가 사라질 수 있음. `proxy set --usb` 재실행 |
| `TLS 실패` 만 보임 | `xraygun ca check` 로 CA 확인. 설치돼 있으면 피닝일 수 있으므로 3단계 세션으로 판정 |
| 브라우저 요청은 보이고 앱 요청은 없음 | 시스템 프록시를 쓰지 않는 앱일 수 있음. `transport: wireguard` 사용 |
| `1차 도메인 미지정` | `traffic.first_party_hosts` 나 `target.api_hosts` 에 앱 회사의 서버 지정 |
| `수집 토큰 불일치(401)` | 서버와 프록시 도구의 `XRAYGUN_INGEST_TOKEN` 이 같은지 확인 |
| `수집 거부(403)` | 다른 PC 에서 보낸 요청. SSH 터널 사용 |
| `SSH 키 인증 실패`, `SSH 호스트 키 미등록` | `--ssh-key` 확인, `ssh` 로 한 번 접속해 호스트 키 등록 |
