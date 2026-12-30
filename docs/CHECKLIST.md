# 모바일 앱 취약점 진단 체크리스트 (OWASP MASVS v2.1.0 / MASWE v1.0.0 / MASTG v2.0.0 / Mobile Top 10 2024)

자동 생성 문서. `python scripts/export_checklist.py` 로 다시 생성하며 직접 수정하지 않는다. 원본은 `xraygun/checklists/parts/*.yaml` (병합: `python scripts/merge_checklist.py`).

- 원본: `xraygun/checklists/mobile_masvs_ko.yaml` (버전 1.0)
- 표준: OWASP MASVS v2.1.0 / MASWE v1.0.0 / MASTG v2.0.0 / Mobile Top 10 2024
- 항목 98개 / 그룹 8개 / 참조 MASWE 78개 / 참조 MASTG 테스트 202개 / 사용 플러그인 51종

## 통계

| 구분 | 값 |
|---|---|
| 방식 | 자동+수동 96, 수동 2 |
| 심각도 | 상 36, 중 52, 하 10 |
| 플랫폼 | android+ios 71, android 전용 14, ios 전용 13 |
| 자동 점검 스펙 | 전체 282, 주기 지정 92, 후킹 hook.* 48, 트래픽 flow.* 17 |
| 후킹 스크립트 | 59종 연결 |
| 수동 점검표 | 65개: STORAGE-04, STORAGE-09, CRYPTO-02, CRYPTO-03, CRYPTO-04, CRYPTO-05, CRYPTO-06, CRYPTO-07, CRYPTO-08, CRYPTO-09, CRYPTO-10, CRYPTO-11, CRYPTO-12, CRYPTO-13, AUTH-02, AUTH-03, AUTH-04, AUTH-05, AUTH-06, AUTH-07, AUTH-08, AUTH-09, PLATFORM-01, PLATFORM-02, PLATFORM-04, PLATFORM-07, PLATFORM-08, PLATFORM-10, PLATFORM-14, PLATFORM-15, PLATFORM-16, CODE-01, CODE-04, CODE-07, CODE-08, CODE-09, CODE-10, CODE-12, RESILIENCE-01, RESILIENCE-02, RESILIENCE-03, RESILIENCE-04, RESILIENCE-05, RESILIENCE-06, RESILIENCE-07, RESILIENCE-08, RESILIENCE-09, RESILIENCE-10, RESILIENCE-12, RESILIENCE-14, RESILIENCE-18, RESILIENCE-19, PRIVACY-01, PRIVACY-02, PRIVACY-03, PRIVACY-04, PRIVACY-05, PRIVACY-06, PRIVACY-07, PRIVACY-08, PRIVACY-09, PRIVACY-11, PRIVACY-12, PRIVACY-13, PRIVACY-14 |

표기: 심각도 상/중/하/정보 = high/medium/low/info, 방식 자동/자동+수동/수동 = auto/hybrid/manual. 점검 코드는 플랫폼 상세 점검 코드(아래 표)이며 자동 점검 플러그인 뒤의 주기는 모니터링 실행의 최소 간격(초, 실행 완료 시점부터 계산), 상한은 플러그인 1회 실행 시간 상한(초, 생략 시 엔진 기본 120)이다. 항목 설명과 수동 점검 절차(howto)는 `xraygun items --json` 또는 TUI·대시보드 상세 패널에서 확인한다. hook.observe 뒤의 scripts 는 연결 후킹 스크립트(내장 이름 또는 custom/ 경로), (증적) 은 판정 없이 증적만 남기는 스펙 표시. flow.* 는 캡처 세션의 프록시 플로우를 평가하며 flow.pinning 은 항목별 CA 신뢰 단계 세션(NETWORK-04 none, NETWORK-05 user, NETWORK-06 system)만 판정 근거로 사용. 수동 점검표의 항목은 도구만으로 확실하게 판정할 수 없는 항목이다. 자동 점검이 취약이나 오류를 낼 때만 결과로 옮기고, 의심할 근거는 점검표 안에 단서로 남긴다.

## 목차

- [저장소 (MASVS-STORAGE)](#group-STORAGE) (9개)
- [암호화 (MASVS-CRYPTO)](#group-CRYPTO) (13개)
- [인증·인가 (MASVS-AUTH)](#group-AUTH) (9개)
- [네트워크 (MASVS-NETWORK)](#group-NETWORK) (6개)
- [플랫폼 상호작용 (MASVS-PLATFORM)](#group-PLATFORM) (16개)
- [코드 품질 (MASVS-CODE)](#group-CODE) (12개)
- [복원력 (MASVS-RESILIENCE)](#group-RESILIENCE) (19개)
- [프라이버시 (MASVS-PRIVACY)](#group-PRIVACY) (14개)
- [표준 커버리지](#coverage)
- [플랫폼 상세 점검 코드](#covers)

<a id="group-STORAGE"></a>

## 저장소 (MASVS-STORAGE)

단말 내 민감 데이터의 안전한 저장과 유출 방지

MASVS 컨트롤: MASVS-STORAGE-1, MASVS-STORAGE-2

| ID | 항목 | 심각도 | 방식 | 플랫폼 | MASVS | MASWE | MASTG | Top10 | 점검 코드 | 자동 점검 플러그인 |
|---|---|---|---|---|---|---|---|---|---|---|
| STORAGE-01 | 내부 저장소 민감 데이터 비암호화 저장 | 상 | 자동+수동 | android, ios | MASVS-STORAGE-1 | MASWE-0001 | MASTG-TEST-0207, MASTG-TEST-0287, MASTG-TEST-0300, MASTG-TEST-0301, MASTG-TEST-0302, MASTG-TEST-0304, MASTG-TEST-0305, MASTG-TEST-0306, MASTG-TEST-0320, MASTG-TEST-0388 | M9, M1, M8 | COMMON-02 | source.grep, adb.prefs_plaintext (주기 60초), adb.sqlite_scan (주기 120초) (상한 300초), ios.storage_scan (주기 120초) (상한 300초), ios.binary_strings, hook.observe (scripts=storage_writes_android, storage_writes_ios, keychain_access_ios) (주기 20초) (상한 30초) |
| STORAGE-02 | iOS Data Protection 클래스 미적용 파일 저장 | 중 | 자동+수동 | ios | MASVS-STORAGE-1 | MASWE-0001 | MASTG-TEST-0299 | M9 | IOS-02 | ios.entitlements (check=data-protection), ios.binary_strings, source.grep, ios.storage_scan (주기 300초) (상한 180초), hook.observe (scripts=file_protection_ios) (주기 30초) (상한 30초) |
| STORAGE-03 | 외부·공유 저장소 민감 데이터 비암호화 저장 | 상 | 자동+수동 | android, ios | MASVS-STORAGE-1 | MASWE-0002 | MASTG-TEST-0200, MASTG-TEST-0201, MASTG-TEST-0202, MASTG-TEST-0303 | M9, M1, M8 | COMMON-02 | source.grep, adb.file_permissions (주기 120초) (상한 180초), ios.bundle_inventory, ios.binary_strings, hook.observe (scripts=external_storage_android) (주기 30초) (상한 30초) |
| STORAGE-04 | Android Keystore 외부 암호 키 저장 | 상 | 자동+수동 | android | MASVS-STORAGE-1 | MASWE-0003 | MASTG-TEST-0212 | M9, M10 | AND-03 | source.grep, hook.observe (scripts=crypto_params_android) (증적) (주기 30초) (상한 30초) |
| STORAGE-05 | Keychain 외부 키 저장 및 접근성 클래스 설정 미흡 | 상 | 자동+수동 | ios | MASVS-STORAGE-1 | MASWE-0003 | MASTG-TEST-0213, MASTG-TEST-0214 | M9, M10, M1 | IOS-01 | ios.binary_strings, source.grep, ios.storage_scan (주기 300초) (상한 180초), hook.observe (scripts=keychain_access_ios) (주기 30초) (상한 30초) |
| STORAGE-06 | 앱 패키지 내 하드코딩 시크릿·자격증명 | 상 | 자동+수동 | android, ios | MASVS-STORAGE-1 | MASWE-0004 | - | M9, M1, M2, M7, M8 | COMMON-01 | secrets.scan, source.grep, ios.binary_strings |
| STORAGE-07 | 로그·크래시 리포트 민감 데이터 기록 | 상 | 자동+수동 | android, ios | MASVS-STORAGE-2 | MASWE-0005 | MASTG-TEST-0203, MASTG-TEST-0231, MASTG-TEST-0296, MASTG-TEST-0297 | M9, M1, M6 | COMMON-03 | source.grep, adb.logcat_sensitive (주기 10초), ios.syslog_sensitive (주기 15초), ios.binary_strings, hook.observe (scripts=logging_android, logging_ios) (주기 15초) (상한 30초) |
| STORAGE-08 | Android 백업 허용 및 민감 데이터 백업 제외 규칙 미흡 | 상 | 자동+수동 | android | MASVS-STORAGE-2 | MASWE-0006 | MASTG-TEST-0216, MASTG-TEST-0262 | M9, M8, M6 | AND-01 | manifest.allow_backup, adb.allow_backup (주기 60초), source.grep |
| STORAGE-09 | iOS 백업 제외 속성 미적용 민감 파일 | 상 | 자동+수동 | ios | MASVS-STORAGE-2 | MASWE-0006 | MASTG-TEST-0215, MASTG-TEST-0298 | M9, M6 | - | ios.binary_strings, source.grep, hook.observe (scripts=backup_eligible_ios) (주기 30초) (상한 30초) |

<a id="group-CRYPTO"></a>

## 암호화 (MASVS-CRYPTO)

검증된 강력한 암호 알고리즘의 올바른 사용과 암호 키의 안전한 생성·보호·관리

MASVS 컨트롤: MASVS-CRYPTO-1, MASVS-CRYPTO-2

| ID | 항목 | 심각도 | 방식 | 플랫폼 | MASVS | MASWE | MASTG | Top10 | 점검 코드 | 자동 점검 플러그인 |
|---|---|---|---|---|---|---|---|---|---|---|
| CRYPTO-01 | 취약 대칭 암호 알고리즘 및 운용 모드 사용 | 상 | 자동+수동 | android, ios | MASVS-CRYPTO-1 | MASWE-0007 | MASTG-TEST-0221, MASTG-TEST-0210, MASTG-TEST-0232, MASTG-TEST-0317, MASTG-TEST-0350 | M10 | COMMON-04 | source.grep, ios.binary_strings, hook.observe (scripts=crypto_params_android, crypto_params_ios) (주기 30초) (상한 30초) |
| CRYPTO-02 | 암호 키·IV 하드코딩 및 초기화 벡터 재사용 | 상 | 자동+수동 | android, ios | MASVS-CRYPTO-1 | MASWE-0007 | MASTG-TEST-0309, MASTG-TEST-0310 | M10, M1 | COMMON-04 | source.grep, adb.logcat_sensitive (주기 15초), ios.syslog_sensitive (주기 20초), hook.observe (scripts=crypto_params_android, crypto_params_ios) (주기 30초) (상한 30초) |
| CRYPTO-03 | 암호 키 용도 혼용 및 Security Provider 명시 지정 | 중 | 자동+수동 | android, ios | MASVS-CRYPTO-1 | MASWE-0007 | MASTG-TEST-0307, MASTG-TEST-0308, MASTG-TEST-0312 | M10 | - | source.grep, ios.binary_strings, hook.observe (scripts=crypto_params_android, crypto_params_ios) (주기 30초) (상한 30초) |
| CRYPTO-04 | 취약 해시 알고리즘 사용 | 중 | 자동+수동 | android, ios | MASVS-CRYPTO-1 | MASWE-0008 | MASTG-TEST-0211 | M10 | COMMON-04 | source.grep, ios.binary_strings, hook.observe (scripts=crypto_params_android, crypto_params_ios) (증적) (주기 30초) (상한 30초) |
| CRYPTO-05 | 메시지 인증 코드(MAC) 미적용 및 부적절 사용 | 중 | 자동+수동 | android, ios | MASVS-CRYPTO-1 | MASWE-0009 | - | M10 | - | source.grep |
| CRYPTO-06 | 취약 전자서명 생성 | 중 | 자동+수동 | android, ios | MASVS-CRYPTO-1 | MASWE-0010 | - | M10 | - | source.grep |
| CRYPTO-07 | 전자서명 검증 누락 및 우회 가능 구현 | 상 | 자동+수동 | android, ios | MASVS-CRYPTO-1 | MASWE-0011 | - | M10, M2, M7 | - | source.grep |
| CRYPTO-08 | 비암호학적 난수 생성기 사용 | 중 | 자동+수동 | android, ios | MASVS-CRYPTO-1 | MASWE-0012 | MASTG-TEST-0204, MASTG-TEST-0205, MASTG-TEST-0311, MASTG-TEST-0349 | M10 | - | source.grep, ios.binary_strings, hook.observe (scripts=random_ios, crypto_params_android) (주기 30초) (상한 30초) |
| CRYPTO-09 | 암호 키 생성 미흡 (키 길이 부족·비보안 생성) | 중 | 자동+수동 | android, ios | MASVS-CRYPTO-2 | MASWE-0013 | MASTG-TEST-0208, MASTG-TEST-0209 | M10 | AND-03 | source.grep |
| CRYPTO-10 | 비밀번호 기반 키 파생 미흡 | 중 | 자동+수동 | android, ios | MASVS-CRYPTO-2 | MASWE-0014 | - | M10 | - | source.grep |
| CRYPTO-11 | 암호 키 교체(로테이션) 미구현 | 하 | 자동+수동 | android, ios | MASVS-CRYPTO-2 | MASWE-0015 | - | M10, M1 | - | source.grep |
| CRYPTO-12 | 암호 키 접근 제한(사용자 인증·잠금 상태·하드웨어 보호) 미설정 | 중 | 자동+수동 | android, ios | MASVS-CRYPTO-2 | MASWE-0016 | - | M10, M3 | AND-03 | source.grep, ios.binary_strings, hook.observe (scripts=crypto_params_android, biometric_android, keychain_access_ios) (증적) (주기 30초) (상한 30초) |
| CRYPTO-13 | 기기 보안 잠금 설정 미검증 | 중 | 자동+수동 | android, ios | MASVS-CRYPTO-2 | MASWE-0017 | MASTG-TEST-0247, MASTG-TEST-0249, MASTG-TEST-0248, MASTG-TEST-0246 | M9, M10 | - | source.grep, ios.binary_strings, hook.observe (scripts=screen_lock_android, screen_lock_ios) (주기 30초) (상한 30초) |

<a id="group-AUTH"></a>

## 인증·인가 (MASVS-AUTH)

백엔드 인증·인가 프로토콜, 로컬 인증, 민감 작업 추가 인증의 안전한 구현

MASVS 컨트롤: MASVS-AUTH-1, MASVS-AUTH-2, MASVS-AUTH-3

| ID | 항목 | 심각도 | 방식 | 플랫폼 | MASVS | MASWE | MASTG | Top10 | 점검 코드 | 자동 점검 플러그인 |
|---|---|---|---|---|---|---|---|---|---|---|
| AUTH-01 | 앱 컴포넌트 인증·인가 부재 | 상 | 자동+수동 | android, ios | MASVS-AUTH-1 | MASWE-0018 | MASTG-TEST-0355, MASTG-TEST-0356, MASTG-TEST-0357, MASTG-TEST-0364, MASTG-TEST-0365, MASTG-TEST-0366 | M3, M8 | AND-04 | manifest.exported, source.grep, ios.plist_url_schemes |
| AUTH-02 | 서버 측 인가·세션 토큰 관리 미흡 | 상 | 자동+수동 | android, ios | MASVS-AUTH-1 | MASWE-0018 | - | M3, M1, M9 | COMMON-06 | source.grep, ios.binary_strings, flow.session (주기 30초) (상한 60초), hook.observe (scripts=network_apis_android, network_apis_ios) (증적) (주기 30초) (상한 30초) |
| AUTH-03 | 자격증명 자동 완성 지원 부재 | 하 | 자동+수동 | android, ios | MASVS-AUTH-1 | MASWE-0019 | - | M3, M1 | - | source.grep, ios.binary_strings |
| AUTH-04 | 로컬 인증 우회 가능 | 상 | 자동+수동 | android, ios | MASVS-AUTH-2 | MASWE-0020 | MASTG-TEST-0266, MASTG-TEST-0267, MASTG-TEST-0327, MASTG-TEST-0329, MASTG-TEST-0330 | M3, M1 | - | source.grep, ios.binary_strings, hook.observe (scripts=biometric_ios, biometric_android) (주기 30초) (상한 30초) |
| AUTH-05 | 민감 거래 비생체 인증 폴백 허용 | 중 | 자동+수동 | android, ios | MASVS-AUTH-2 | MASWE-0021 | MASTG-TEST-0268, MASTG-TEST-0269, MASTG-TEST-0326 | M3 | - | source.grep, ios.binary_strings, hook.observe (scripts=biometric_ios, biometric_android) (주기 30초) (상한 30초) |
| AUTH-06 | 생체 등록 변경 시 키 미무효화 | 중 | 자동+수동 | android, ios | MASVS-AUTH-2 | MASWE-0022 | MASTG-TEST-0270, MASTG-TEST-0271, MASTG-TEST-0328 | M3 | - | source.grep, ios.binary_strings, hook.observe (scripts=biometric_ios, biometric_android) (주기 30초) (상한 30초) |
| AUTH-07 | 민감 작업 추가 인증 미적용 | 중 | 자동+수동 | android, ios | MASVS-AUTH-3 | MASWE-0023 | - | M3 | - | source.grep, ios.binary_strings |
| AUTH-08 | 세션 종료 후 민감 데이터 접근 가능 | 상 | 자동+수동 | android, ios | MASVS-AUTH-3 | MASWE-0024 | - | M3, M1, M9 | COMMON-06 | source.grep, adb.prefs_plaintext (주기 60초), adb.sqlite_scan (주기 120초) (상한 300초), ios.storage_scan (주기 120초) (상한 300초), ios.binary_strings, flow.session (주기 30초) (상한 60초) |
| AUTH-09 | 중요 작업 부인 방지 부재 | 중 | 자동+수동 | android, ios | MASVS-AUTH-3 | MASWE-0025 | - | M3 | - | source.grep, ios.binary_strings |

<a id="group-NETWORK"></a>

## 네트워크 (MASVS-NETWORK)

네트워크 통신의 암호화, 서버 인증서 검증, 신원 피닝을 통한 전송 구간 보호

MASVS 컨트롤: MASVS-NETWORK-1, MASVS-NETWORK-2

| ID | 항목 | 심각도 | 방식 | 플랫폼 | MASVS | MASWE | MASTG | Top10 | 점검 코드 | 자동 점검 플러그인 |
|---|---|---|---|---|---|---|---|---|---|---|
| NETWORK-01 | Android 평문 통신 허용 설정 | 상 | 자동+수동 | android | MASVS-NETWORK-1 | MASWE-0026 | MASTG-TEST-0233, MASTG-TEST-0235, MASTG-TEST-0237, MASTG-TEST-0238, MASTG-TEST-0239 | M5, M1, M8 | AND-01, AND-02 | manifest.cleartext, manifest.nsc, source.grep, hook.observe (scripts=network_apis_android) (주기 20초) (상한 30초), flow.cleartext (증적) (주기 20초) (상한 60초) |
| NETWORK-02 | iOS App Transport Security 평문 통신 허용 설정 | 상 | 자동+수동 | ios | MASVS-NETWORK-1 | MASWE-0026 | MASTG-TEST-0321, MASTG-TEST-0322, MASTG-TEST-0323, MASTG-TEST-0342 | M5, M1, M8 | IOS-03 | ios.plist_ats, ios.binary_strings, source.grep, flow.cleartext (증적) (주기 20초) (상한 60초) |
| NETWORK-03 | 네트워크 트래픽 평문 전송 및 취약 TLS 버전 허용 | 상 | 자동+수동 | android, ios | MASVS-NETWORK-1 | MASWE-0026 | MASTG-TEST-0217, MASTG-TEST-0218, MASTG-TEST-0236, MASTG-TEST-0343, MASTG-TEST-0344, MASTG-TEST-0345, MASTG-TEST-0348 | M5, M1, M10 | COMMON-05 | net.tls_scan, source.grep, ios.binary_strings, flow.cleartext (주기 20초) (상한 60초), flow.tls (주기 30초) (상한 60초), hook.observe (scripts=network_apis_android, network_apis_ios) (증적) (주기 30초) (상한 30초) |
| NETWORK-04 | 서버 인증서 검증 우회 구현 | 상 | 자동+수동 | android, ios | MASVS-NETWORK-1 | MASWE-0027 | MASTG-TEST-0234, MASTG-TEST-0282, MASTG-TEST-0283, MASTG-TEST-0284, MASTG-TEST-0396, MASTG-TEST-0397 | M5, M1, M10 | COMMON-05 | source.grep, ios.binary_strings, flow.pinning (주기 20초) (상한 60초), hook.observe (scripts=trust_eval_android, trust_eval_ios) (주기 20초) (상한 30초) |
| NETWORK-05 | Android 사용자 설치 CA 신뢰 허용 | 중 | 자동+수동 | android | MASVS-NETWORK-1 | MASWE-0027 | MASTG-TEST-0285, MASTG-TEST-0286, MASTG-TEST-0295 | M5, M8 | AND-02 | manifest.nsc, source.grep, flow.pinning (주기 20초) (상한 60초) |
| NETWORK-06 | 서버 신원 피닝 미구현 또는 부적절 구현 | 중 | 자동+수동 | android, ios | MASVS-NETWORK-2 | MASWE-0028 | MASTG-TEST-0242, MASTG-TEST-0243, MASTG-TEST-0244, MASTG-TEST-0385 | M5 | COMMON-05, AND-02 | manifest.nsc, source.grep, ios.binary_strings, flow.pinning (주기 20초) (상한 60초), hook.observe (scripts=pinning_observe_android, pinning_observe_ios, trust_eval_android, trust_eval_ios) (증적) (주기 30초) (상한 30초) |

<a id="group-PLATFORM"></a>

## 플랫폼 상호작용 (MASVS-PLATFORM)

IPC·딥링크·WebView·사용자 인터페이스를 통한 플랫폼 상호작용의 안전한 사용

MASVS 컨트롤: MASVS-PLATFORM-1, MASVS-PLATFORM-2, MASVS-PLATFORM-3

| ID | 항목 | 심각도 | 방식 | 플랫폼 | MASVS | MASWE | MASTG | Top10 | 점검 코드 | 자동 점검 플러그인 |
|---|---|---|---|---|---|---|---|---|---|---|
| PLATFORM-01 | Android 딥링크 출처·입력값 검증 미흡 | 상 | 자동+수동 | android | MASVS-PLATFORM-1 | MASWE-0029 | MASTG-TEST-0393, MASTG-TEST-0394 | M4, M8 | COMMON-07 | manifest.deeplinks, source.grep, hook.observe (scripts=deeplink_android) (주기 30초) (상한 30초) |
| PLATFORM-02 | iOS URL Scheme·Universal Links 처리 미흡 | 상 | 자동+수동 | ios | MASVS-PLATFORM-1 | MASWE-0029 | MASTG-TEST-0370, MASTG-TEST-0371, MASTG-TEST-0395 | M4, M8 | IOS-05, COMMON-07 | ios.plist_url_schemes, ios.binary_strings, source.grep, hook.observe (scripts=deeplink_ios) (주기 30초) (상한 30초) |
| PLATFORM-03 | 클립보드 민감 데이터 노출 | 중 | 자동+수동 | android, ios | MASVS-PLATFORM-1 | MASWE-0030, MASWE-0036 | MASTG-TEST-0276, MASTG-TEST-0277, MASTG-TEST-0278, MASTG-TEST-0279, MASTG-TEST-0280 | M9, M6 | COMMON-03 | adb.clipboard (주기 10초), source.grep, ios.binary_strings, hook.observe (scripts=clipboard_android, pasteboard_ios) (주기 15초) (상한 30초) |
| PLATFORM-04 | iOS 신뢰되지 않은 앱 확장 허용 | 중 | 자동+수동 | ios | MASVS-PLATFORM-1 | MASWE-0031 | MASTG-TEST-0389 | M8 | - | ios.binary_strings, source.grep |
| PLATFORM-05 | Android 컴포넌트 노출 및 권한 보호 미흡 | 상 | 자동+수동 | android | MASVS-PLATFORM-1 | MASWE-0018 | MASTG-TEST-0364, MASTG-TEST-0365, MASTG-TEST-0366, MASTG-TEST-0355, MASTG-TEST-0356 | M8, M3, M4 | AND-04 | manifest.exported, source.grep |
| PLATFORM-06 | FileProvider 공유 경로 범위 과다 | 상 | 자동+수동 | android | MASVS-PLATFORM-1 | MASWE-0018 | MASTG-TEST-0357 | M8, M4 | AND-05 | manifest.fileprovider, source.grep |
| PLATFORM-07 | 암시적 Intent·PendingIntent 안전하지 않은 사용 | 상 | 자동+수동 | android | MASVS-PLATFORM-1 | MASWE-0032 | MASTG-TEST-0372, MASTG-TEST-0374, MASTG-TEST-0381 | M4, M8 | - | source.grep, hook.observe (scripts=implicit_intents_android) (주기 30초) (상한 30초) |
| PLATFORM-08 | WebView JavaScript 브리지로 네이티브 기능 노출 | 상 | 자동+수동 | android, ios | MASVS-PLATFORM-2 | MASWE-0033, MASWE-0034 | MASTG-TEST-0334, MASTG-TEST-0376, MASTG-TEST-0377, MASTG-TEST-0379 | M4, M8 | AND-06 | source.grep, ios.binary_strings, hook.observe (scripts=webview_bridge_android, webview_bridge_ios) (주기 30초) (상한 30초) |
| PLATFORM-09 | WebView 로컬 리소스 접근 허용 설정 | 상 | 자동+수동 | android, ios | MASVS-PLATFORM-2 | MASWE-0034 | MASTG-TEST-0250, MASTG-TEST-0251, MASTG-TEST-0252, MASTG-TEST-0253, MASTG-TEST-0333, MASTG-TEST-0335, MASTG-TEST-0336, MASTG-TEST-0378, MASTG-TEST-0380 | M4, M8 | AND-06 | source.grep, ios.binary_strings, hook.observe (scripts=webview_settings_android, webview_cleanup_android, webview_file_access_ios) (주기 30초) (상한 30초) |
| PLATFORM-10 | WebView 신뢰되지 않은 콘텐츠 로드 | 중 | 자동+수동 | android, ios | MASVS-PLATFORM-2 | MASWE-0035 | MASTG-TEST-0331, MASTG-TEST-0332, MASTG-TEST-0398, MASTG-TEST-0399, MASTG-TEST-0400 | M4, M8, M5 | AND-06, COMMON-07 | source.grep, ios.binary_strings, hook.observe (scripts=webview_urlloading_android, webview_file_access_ios) (주기 30초) (상한 30초) |
| PLATFORM-11 | 사용자 인터페이스 민감 데이터 노출 | 중 | 자동+수동 | android, ios | MASVS-PLATFORM-3 | MASWE-0036 | MASTG-TEST-0258, MASTG-TEST-0313, MASTG-TEST-0314, MASTG-TEST-0316, MASTG-TEST-0346, MASTG-TEST-0347 | M9, M6 | - | source.grep, ios.binary_strings, hook.observe (scripts=text_fields_ios, text_fields_android) (주기 20초) (상한 30초) |
| PLATFORM-12 | 시스템 알림 민감 데이터 노출 | 중 | 자동+수동 | android, ios | MASVS-PLATFORM-3 | MASWE-0037 | MASTG-TEST-0315 | M6, M5 | - | source.grep, ios.binary_strings, hook.observe (scripts=notifications_android) (주기 30초) (상한 30초) |
| PLATFORM-13 | Android 화면 캡처·백그라운드 스냅샷 보호 미적용 | 중 | 자동+수동 | android | MASVS-PLATFORM-3 | MASWE-0038 | MASTG-TEST-0289, MASTG-TEST-0291, MASTG-TEST-0292, MASTG-TEST-0293, MASTG-TEST-0294 | M9, M6 | COMMON-03 | adb.flag_secure (주기 30초), adb.screenshot (주기 30초), source.grep, hook.observe (scripts=screenshot_flags_android) (증적) (주기 30초) (상한 30초) |
| PLATFORM-14 | iOS 백그라운드 스냅샷·화면 캡처 민감 데이터 미마스킹 | 중 | 자동+수동 | ios | MASVS-PLATFORM-3 | MASWE-0038 | MASTG-TEST-0290 | M9, M6 | IOS-08, COMMON-03 | ios.screenshot (주기 30초), ios.binary_strings, source.grep, hook.observe (scripts=background_snapshot_ios) (증적) (주기 30초) (상한 30초) |
| PLATFORM-15 | 오버레이 공격 대응 미흡 | 중 | 자동+수동 | android, ios | MASVS-PLATFORM-3 | MASWE-0039, MASWE-0036 | MASTG-TEST-0340 | M8 | - | source.grep, hook.observe (scripts=accessibility_android) (증적) (주기 30초) (상한 30초) |
| PLATFORM-16 | 접근성 서비스를 통한 민감 데이터 노출 | 중 | 자동+수동 | android, ios | MASVS-PLATFORM-3 | MASWE-0040 | MASTG-TEST-0316, MASTG-TEST-0403, MASTG-TEST-0404 | M9, M6 | - | source.grep, hook.observe (scripts=accessibility_android) (주기 30초) (상한 30초) |

<a id="group-CODE"></a>

## 코드 품질 (MASVS-CODE)

플랫폼 버전·업데이트 강제, 서드파티 컴포넌트와 컴파일러 보호, 신뢰할 수 없는 입력과 동적 코드의 안전한 처리

MASVS 컨트롤: MASVS-CODE-1, MASVS-CODE-2, MASVS-CODE-3, MASVS-CODE-4

| ID | 항목 | 심각도 | 방식 | 플랫폼 | MASVS | MASWE | MASTG | Top10 | 점검 코드 | 자동 점검 플러그인 |
|---|---|---|---|---|---|---|---|---|---|---|
| CODE-01 | 지원 종료 플랫폼 버전 실행 미탐지 | 하 | 자동+수동 | android, ios | MASVS-CODE-1 | MASWE-0041 | MASTG-TEST-0245 | M8 | - | source.grep, ios.binary_strings, manifest.min_sdk |
| CODE-02 | Android targetSdkVersion 최신 플랫폼 미대상 | 중 | 자동+수동 | android | MASVS-CODE-1 | MASWE-0042 | - | M8 | AND-09 | manifest.target_sdk |
| CODE-03 | iOS 최신 SDK 빌드 미적용 | 중 | 자동+수동 | ios | MASVS-CODE-1 | MASWE-0042 | - | M8 | - | ios.bundle_inventory |
| CODE-04 | 강제 업데이트 메커니즘 미구현 | 중 | 자동+수동 | android, ios | MASVS-CODE-2 | MASWE-0043 | MASTG-TEST-0382, MASTG-TEST-0383, MASTG-TEST-0384, MASTG-TEST-0392 | M8, M2 | - | source.grep, ios.binary_strings, hook.observe (scripts=enforced_update_android, enforced_update_ios) (주기 30초) (상한 30초), flow.update (주기 30초) (상한 60초) |
| CODE-05 | 알려진 취약점 보유 서드파티 컴포넌트 사용 | 상 | 자동+수동 | android, ios | MASVS-CODE-3 | MASWE-0044 | MASTG-TEST-0272, MASTG-TEST-0273, MASTG-TEST-0274, MASTG-TEST-0275 | M2 | COMMON-08 | sca.osv, source.sdk_inventory, source.grep, ios.bundle_inventory |
| CODE-06 | 네이티브 바이너리 컴파일러 보호 기능 미적용 | 중 | 자동+수동 | android, ios | MASVS-CODE-3 | MASWE-0045 | MASTG-TEST-0222, MASTG-TEST-0223, MASTG-TEST-0228, MASTG-TEST-0229, MASTG-TEST-0230 | M8 | - | ios.binary_protections, apk.native_libs, source.grep |
| CODE-07 | 지원 종료(deprecated) API 및 기능 사용 | 하 | 자동+수동 | android, ios | MASVS-CODE-3 | MASWE-0046 | - | M8 | - | source.grep, ios.binary_strings |
| CODE-08 | 보안 핵심 기능의 비표준 구현 사용 | 중 | 자동+수동 | android, ios | MASVS-CODE-3 | MASWE-0047 | - | M8, M10, M5 | - | source.grep, ios.binary_strings |
| CODE-09 | 앱 패키지 내 악성 코드 및 공급망 변조 | 상 | 자동+수동 | android, ios | MASVS-CODE-3 | MASWE-0048 | - | M2 | - | source.sdk_inventory, source.grep, ios.binary_strings, flow.hosts (증적) (주기 30초) (상한 60초) |
| CODE-10 | 검증되지 않은 동적 코드 로딩 | 상 | 자동+수동 | android, ios | MASVS-CODE-4 | MASWE-0049 | - | M4, M2 | - | source.grep, ios.binary_strings |
| CODE-11 | 로컬 데이터베이스 SQL 인젝션 | 상 | 자동+수동 | android, ios | MASVS-CODE-4 | MASWE-0050 | MASTG-TEST-0339 | M4 | COMMON-07 | source.grep, ios.binary_strings |
| CODE-12 | 신뢰할 수 없는 데이터 역직렬화·파싱 및 입력 검증 부재 | 상 | 자동+수동 | android, ios | MASVS-CODE-4 | MASWE-0050 | MASTG-TEST-0337, MASTG-TEST-0375, MASTG-TEST-0386 | M4 | COMMON-07 | source.grep, ios.binary_strings, hook.observe (scripts=intent_results_android) (주기 30초) (상한 30초) |

<a id="group-RESILIENCE"></a>

## 복원력 (MASVS-RESILIENCE)

실행 환경 무결성 검증, 변조 방지, 정적·동적 분석 방해를 통한 리버스 엔지니어링 저항성

MASVS 컨트롤: MASVS-RESILIENCE-1, MASVS-RESILIENCE-2, MASVS-RESILIENCE-3, MASVS-RESILIENCE-4

| ID | 항목 | 심각도 | 방식 | 플랫폼 | MASVS | MASWE | MASTG | Top10 | 점검 코드 | 자동 점검 플러그인 |
|---|---|---|---|---|---|---|---|---|---|---|
| RESILIENCE-01 | Android 루팅 탐지 미구현 | 중 | 자동+수동 | android | MASVS-RESILIENCE-1 | MASWE-0051 | MASTG-TEST-0324, MASTG-TEST-0325 | M7 | AND-08 | adb.root_detection (주기 30초), source.grep, hook.observe (scripts=root_detection_android) (주기 30초) (상한 30초) |
| RESILIENCE-02 | iOS 탈옥 탐지 미구현 | 중 | 자동+수동 | ios | MASVS-RESILIENCE-1 | MASWE-0051 | MASTG-TEST-0240, MASTG-TEST-0241 | M7 | IOS-09 | ios.jailbreak_detection (주기 30초) (상한 180초), ios.binary_strings, source.grep, hook.observe (scripts=jailbreak_detection_ios) (주기 30초) (상한 30초) |
| RESILIENCE-03 | 앱 가상화·복제 환경 탐지 미구현 | 중 | 자동+수동 | android, ios | MASVS-RESILIENCE-1 | MASWE-0052 | - | M7 | - | source.grep, ios.binary_strings |
| RESILIENCE-04 | 에뮬레이터·가상 기기 탐지 미구현 | 중 | 자동+수동 | android, ios | MASVS-RESILIENCE-1 | MASWE-0053 | MASTG-TEST-0351, MASTG-TEST-0367 | M7 | AND-08 | adb.emulator_detection (주기 60초), source.grep, ios.binary_strings, hook.observe (scripts=emulator_detection_android, virtual_device_ios) (주기 30초) (상한 30초) |
| RESILIENCE-05 | 기기 무결성 증명(Device Attestation) 미구현 | 중 | 자동+수동 | android, ios | MASVS-RESILIENCE-1 | MASWE-0054 | - | M7 | AND-07 | source.grep, ios.binary_strings |
| RESILIENCE-06 | 악성 앱·악성 환경 탐지 미구현 | 하 | 자동+수동 | android, ios | MASVS-RESILIENCE-2 | MASWE-0055 | - | M7 | - | source.grep, ios.binary_strings |
| RESILIENCE-07 | Android 앱 증명(Play Integrity) 미구현 및 APK 서명 검증 미흡 | 중 | 자동+수동 | android | MASVS-RESILIENCE-2 | MASWE-0056 | MASTG-TEST-0224, MASTG-TEST-0225 | M7, M2 | AND-07 | source.grep, apk.signing_cert |
| RESILIENCE-08 | iOS App Attest 미구현 및 코드 서명 형식 미흡 | 중 | 자동+수동 | ios | MASVS-RESILIENCE-2 | MASWE-0056 | MASTG-TEST-0220 | M7, M2 | IOS-06 | ios.entitlements (check=app-attest), ios.binary_strings, source.grep |
| RESILIENCE-09 | 앱 리소스·저장 데이터 무결성 미검증 | 하 | 자동+수동 | android, ios | MASVS-RESILIENCE-2 | MASWE-0057 | MASTG-TEST-0338, MASTG-TEST-0387 | M7, M3, M4 | - | source.grep, ios.binary_strings |
| RESILIENCE-10 | 런타임 코드 무결성·후킹 탐지 미구현 | 중 | 자동+수동 | android, ios | MASVS-RESILIENCE-2 | MASWE-0058 | MASTG-TEST-0341, MASTG-TEST-0354 | M7 | - | source.grep, ios.binary_strings, hook.probe (주기 30초) (상한 30초) |
| RESILIENCE-11 | 코드 난독화 미적용 | 중 | 자동+수동 | android, ios | MASVS-RESILIENCE-3 | MASWE-0059 | MASTG-TEST-0368, MASTG-TEST-0369, MASTG-TEST-0391 | M7 | AND-08 | source.obfuscation, source.grep, ios.binary_strings |
| RESILIENCE-12 | 리소스·에셋 난독화 미적용 | 하 | 자동+수동 | android, ios | MASVS-RESILIENCE-3 | MASWE-0060 | - | M7 | - | source.grep |
| RESILIENCE-13 | 디버그 아티팩트 잔존 | 중 | 자동+수동 | android, ios | MASVS-RESILIENCE-3 | MASWE-0061 | MASTG-TEST-0219, MASTG-TEST-0263, MASTG-TEST-0264, MASTG-TEST-0265, MASTG-TEST-0288, MASTG-TEST-0358, MASTG-TEST-0359 | M7, M8 | COMMON-09 | source.grep, adb.logcat_sensitive (주기 15초), ios.binary_strings, ios.bundle_inventory, hook.observe (scripts=strictmode_android, logging_android, logging_ios) (주기 30초) (상한 30초) |
| RESILIENCE-14 | 애플리케이션 계층 페이로드 암호화 미적용 | 하 | 자동+수동 | android, ios | MASVS-RESILIENCE-3 | MASWE-0062 | - | M7, M5 | - | source.grep, ios.binary_strings, flow.sensitive (증적) (주기 30초) (상한 60초) |
| RESILIENCE-15 | Android debuggable 활성 빌드 배포 | 상 | 자동+수동 | android | MASVS-RESILIENCE-4 | MASWE-0063 | MASTG-TEST-0226 | M7, M8 | COMMON-09 | manifest.debuggable, adb.debuggable (주기 60초) |
| RESILIENCE-16 | WebView 원격 디버깅·검사 도구 노출 | 상 | 자동+수동 | android, ios | MASVS-RESILIENCE-4 | MASWE-0063 | MASTG-TEST-0227 | M7, M8 | - | adb.webview_debug (주기 60초), source.grep, ios.binary_strings, hook.observe (scripts=webview_debug_android, webview_debug_ios) (주기 30초) (상한 30초) |
| RESILIENCE-17 | iOS get-task-allow entitlement 잔존 | 상 | 자동+수동 | ios | MASVS-RESILIENCE-4 | MASWE-0063 | MASTG-TEST-0261 | M7, M8, M2 | IOS-04, COMMON-09 | ios.entitlements (check=get-task-allow) |
| RESILIENCE-18 | 디버거 연결 탐지 미구현 | 중 | 자동+수동 | android, ios | MASVS-RESILIENCE-4 | MASWE-0064 | MASTG-TEST-0352, MASTG-TEST-0353, MASTG-TEST-0401, MASTG-TEST-0402 | M7 | - | source.grep, ios.binary_strings, hook.observe (scripts=debugger_detection_android, debugger_detection_ios) (주기 30초) (상한 30초) |
| RESILIENCE-19 | 동적 계측 도구 탐지 미구현 | 중 | 자동+수동 | android, ios | MASVS-RESILIENCE-4 | MASWE-0065 | - | M7 | - | adb.frida_detection (주기 15초), source.grep, ios.binary_strings |

<a id="group-PRIVACY"></a>

## 프라이버시 (MASVS-PRIVACY)

사용자 데이터·리소스 접근 최소화, 사용자 식별 방지, 데이터 수집·사용의 투명한 공개, 사용자의 데이터 통제권 보장

MASVS 컨트롤: MASVS-PRIVACY-1, MASVS-PRIVACY-2, MASVS-PRIVACY-3, MASVS-PRIVACY-4

| ID | 항목 | 심각도 | 방식 | 플랫폼 | MASVS | MASWE | MASTG | Top10 | 점검 코드 | 자동 점검 플러그인 |
|---|---|---|---|---|---|---|---|---|---|---|
| PRIVACY-01 | Android 과다 권한 요청 및 권한 관리 미흡 | 중 | 자동+수동 | android | MASVS-PRIVACY-1 | MASWE-0066 | MASTG-TEST-0254, MASTG-TEST-0255, MASTG-TEST-0256, MASTG-TEST-0257 | M6, M8 | - | manifest.permissions, source.grep, hook.observe (scripts=permissions_android) (증적) (주기 30초) (상한 30초) |
| PRIVACY-02 | iOS 보호 리소스 목적 문자열 부정확 및 entitlement 과다 | 중 | 자동+수동 | ios | MASVS-PRIVACY-1 | MASWE-0066 | MASTG-TEST-0360, MASTG-TEST-0361, MASTG-TEST-0362, MASTG-TEST-0363, MASTG-TEST-0390 | M6, M8 | - | ios.entitlements (check=summary), ios.binary_strings, source.grep, hook.observe (scripts=protected_resources_ios, entitlement_apis_ios) (주기 30초) (상한 30초) |
| PRIVACY-03 | 사용자 데이터 익명화·가명화 조치 미적용 | 중 | 자동+수동 | android, ios | MASVS-PRIVACY-2 | MASWE-0067 | - | M6 | - | source.grep, ios.binary_strings |
| PRIVACY-04 | 고유·영구 식별자를 이용한 사용자 추적 | 중 | 자동+수동 | android, ios | MASVS-PRIVACY-2 | MASWE-0068 | - | M6 | - | source.grep, ios.binary_strings, adb.logcat_sensitive (주기 15초), ios.syslog_sensitive (주기 20초), hook.observe (scripts=identifiers_android, identifiers_ios) (증적) (주기 30초) (상한 30초), flow.sensitive (증적) (주기 30초) (상한 60초) |
| PRIVACY-05 | 프라이버시 보호 대안 기능 미사용 | 하 | 자동+수동 | android, ios | MASVS-PRIVACY-2 | MASWE-0069 | - | M6 | - | source.grep, ios.binary_strings |
| PRIVACY-06 | 프라이버시 관련 동작 사전 고지 미흡 | 중 | 수동 | android, ios | MASVS-PRIVACY-2 | MASWE-0070 | - | M6 | - | - |
| PRIVACY-07 | 프라이버시 관련 동작 기본값 과다 공개 | 중 | 자동+수동 | android, ios | MASVS-PRIVACY-2 | MASWE-0071 | - | M6 | - | source.grep, flow.hosts (주기 30초) (상한 60초) |
| PRIVACY-08 | 개인정보 처리방침 부재·불명확·실제 동작 불일치 | 중 | 자동+수동 | android, ios | MASVS-PRIVACY-3 | MASWE-0072 | - | M6 | COMMON-10 | source.grep |
| PRIVACY-09 | 스토어 데이터 수집 선언과 실제 수집 동작 불일치 | 상 | 자동+수동 | android, ios | MASVS-PRIVACY-3 | MASWE-0073 | MASTG-TEST-0206, MASTG-TEST-0318, MASTG-TEST-0319 | M6 | COMMON-10 | source.grep, source.sdk_inventory, ios.binary_strings, hook.observe (scripts=sdk_data_android, sdk_data_ios) (주기 30초) (상한 30초), flow.sensitive (증적) (주기 30초) (상한 60초) |
| PRIVACY-10 | iOS Privacy Manifest·Required Reason API·추적 도메인 선언 불일치 | 중 | 자동+수동 | ios | MASVS-PRIVACY-3 | MASWE-0073, MASWE-0074 | MASTG-TEST-0281 | M6 | IOS-07 | ios.privacy_manifest, ios.binary_strings, source.grep, flow.hosts (주기 30초) (상한 60초) |
| PRIVACY-11 | 재현 가능 빌드 미제공 | 하 | 자동+수동 | android, ios | MASVS-PRIVACY-3 | MASWE-0075 | - | M2 | - | source.grep |
| PRIVACY-12 | 사용자 데이터 관리 기능(삭제·내보내기·정정) 부재 | 중 | 자동+수동 | android, ios | MASVS-PRIVACY-4 | MASWE-0076 | - | M6 | - | source.grep |
| PRIVACY-13 | 사용자 데이터 공개 범위 통제 미흡 | 중 | 수동 | android, ios | MASVS-PRIVACY-4 | MASWE-0077 | - | M6, M3 | - | - |
| PRIVACY-14 | 데이터 처리 전 동의 획득 미흡 및 모호한 동의 방식 | 상 | 자동+수동 | android, ios | MASVS-PRIVACY-4 | MASWE-0078 | - | M6 | - | source.grep, ios.binary_strings, flow.hosts (주기 30초) (상한 60초) |

<a id="coverage"></a>

## 표준 커버리지

체크리스트가 각 표준 식별자를 어느 항목으로 다루는지 나타낸다. 모든 MASVS 컨트롤(24개)과 MASWE 약점(78개)은 최소 1개 항목에 매핑되어야 하며 `python scripts/validate_checklist.py` 가 이를 검증한다.

### MASVS 컨트롤 → 항목

| MASVS 컨트롤 | 항목 수 | 항목 ID |
|---|---|---|
| MASVS-STORAGE-1 | 6 | STORAGE-01, STORAGE-02, STORAGE-03, STORAGE-04, STORAGE-05, STORAGE-06 |
| MASVS-STORAGE-2 | 3 | STORAGE-07, STORAGE-08, STORAGE-09 |
| MASVS-CRYPTO-1 | 8 | CRYPTO-01, CRYPTO-02, CRYPTO-03, CRYPTO-04, CRYPTO-05, CRYPTO-06, CRYPTO-07, CRYPTO-08 |
| MASVS-CRYPTO-2 | 5 | CRYPTO-09, CRYPTO-10, CRYPTO-11, CRYPTO-12, CRYPTO-13 |
| MASVS-AUTH-1 | 3 | AUTH-01, AUTH-02, AUTH-03 |
| MASVS-AUTH-2 | 3 | AUTH-04, AUTH-05, AUTH-06 |
| MASVS-AUTH-3 | 3 | AUTH-07, AUTH-08, AUTH-09 |
| MASVS-NETWORK-1 | 5 | NETWORK-01, NETWORK-02, NETWORK-03, NETWORK-04, NETWORK-05 |
| MASVS-NETWORK-2 | 1 | NETWORK-06 |
| MASVS-PLATFORM-1 | 7 | PLATFORM-01, PLATFORM-02, PLATFORM-03, PLATFORM-04, PLATFORM-05, PLATFORM-06, PLATFORM-07 |
| MASVS-PLATFORM-2 | 3 | PLATFORM-08, PLATFORM-09, PLATFORM-10 |
| MASVS-PLATFORM-3 | 6 | PLATFORM-11, PLATFORM-12, PLATFORM-13, PLATFORM-14, PLATFORM-15, PLATFORM-16 |
| MASVS-CODE-1 | 3 | CODE-01, CODE-02, CODE-03 |
| MASVS-CODE-2 | 1 | CODE-04 |
| MASVS-CODE-3 | 5 | CODE-05, CODE-06, CODE-07, CODE-08, CODE-09 |
| MASVS-CODE-4 | 3 | CODE-10, CODE-11, CODE-12 |
| MASVS-RESILIENCE-1 | 5 | RESILIENCE-01, RESILIENCE-02, RESILIENCE-03, RESILIENCE-04, RESILIENCE-05 |
| MASVS-RESILIENCE-2 | 5 | RESILIENCE-06, RESILIENCE-07, RESILIENCE-08, RESILIENCE-09, RESILIENCE-10 |
| MASVS-RESILIENCE-3 | 4 | RESILIENCE-11, RESILIENCE-12, RESILIENCE-13, RESILIENCE-14 |
| MASVS-RESILIENCE-4 | 5 | RESILIENCE-15, RESILIENCE-16, RESILIENCE-17, RESILIENCE-18, RESILIENCE-19 |
| MASVS-PRIVACY-1 | 2 | PRIVACY-01, PRIVACY-02 |
| MASVS-PRIVACY-2 | 5 | PRIVACY-03, PRIVACY-04, PRIVACY-05, PRIVACY-06, PRIVACY-07 |
| MASVS-PRIVACY-3 | 4 | PRIVACY-08, PRIVACY-09, PRIVACY-10, PRIVACY-11 |
| MASVS-PRIVACY-4 | 3 | PRIVACY-12, PRIVACY-13, PRIVACY-14 |

### MASWE 약점 → 항목

| MASWE ID | 제목 | 카테고리 | 항목 수 | 항목 ID |
|---|---|---|---|---|
| MASWE-0001 | Sensitive Data Stored Unencrypted in Private Storage | MASVS-STORAGE | 2 | STORAGE-01, STORAGE-02 |
| MASWE-0002 | Sensitive Data Stored Unencrypted Outside of Private Storage | MASVS-STORAGE | 1 | STORAGE-03 |
| MASWE-0003 | Cryptographic Keys Stored Outside of Platform Keystore | MASVS-STORAGE | 2 | STORAGE-04, STORAGE-05 |
| MASWE-0004 | Sensitive Data Hardcoded in the App Package | MASVS-STORAGE | 1 | STORAGE-06 |
| MASWE-0005 | Insertion of Sensitive Data into Logs | MASVS-STORAGE | 1 | STORAGE-07 |
| MASWE-0006 | Sensitive Data Not Excluded From Backup | MASVS-STORAGE | 2 | STORAGE-08, STORAGE-09 |
| MASWE-0007 | Improper Encryption | MASVS-CRYPTO | 3 | CRYPTO-01, CRYPTO-02, CRYPTO-03 |
| MASWE-0008 | Improper Hashing | MASVS-CRYPTO | 1 | CRYPTO-04 |
| MASWE-0009 | Improper Use of Message Authentication Code (MAC) | MASVS-CRYPTO | 1 | CRYPTO-05 |
| MASWE-0010 | Improper Generation of Cryptographic Signatures | MASVS-CRYPTO | 1 | CRYPTO-06 |
| MASWE-0011 | Improper Verification of Cryptographic Signature | MASVS-CRYPTO | 1 | CRYPTO-07 |
| MASWE-0012 | Improper Random Number Generation | MASVS-CRYPTO | 1 | CRYPTO-08 |
| MASWE-0013 | Improper Cryptographic Key Generation | MASVS-CRYPTO | 1 | CRYPTO-09 |
| MASWE-0014 | Improper Cryptographic Key Derivation | MASVS-CRYPTO | 1 | CRYPTO-10 |
| MASWE-0015 | Cryptographic Key Rotation Not Implemented | MASVS-CRYPTO | 1 | CRYPTO-11 |
| MASWE-0016 | Cryptographic Key Access Not Restricted | MASVS-CRYPTO | 1 | CRYPTO-12 |
| MASWE-0017 | Device Secure Lock Not Enforced | MASVS-CRYPTO | 1 | CRYPTO-13 |
| MASWE-0018 | Lack of Authentication or Authorization on App Components | MASVS-AUTH | 4 | AUTH-01, AUTH-02, PLATFORM-05, PLATFORM-06 |
| MASWE-0019 | Lack of Auto-fill Support for Credential Providers | MASVS-AUTH | 1 | AUTH-03 |
| MASWE-0020 | Local Authentication Can Be Bypassed | MASVS-AUTH | 1 | AUTH-04 |
| MASWE-0021 | Fallback to Non-biometric Credentials Allowed for Sensitive Transactions | MASVS-AUTH | 1 | AUTH-05 |
| MASWE-0022 | Crypto Keys Not Invalidated on New Biometric Enrollment | MASVS-AUTH | 1 | AUTH-06 |
| MASWE-0023 | Step-Up Authentication Not Implemented for Sensitive Actions | MASVS-AUTH | 1 | AUTH-07 |
| MASWE-0024 | Sensitive Data Accessible After Session Termination | MASVS-AUTH | 1 | AUTH-08 |
| MASWE-0025 | Lack of Non-Repudiation for Critical Actions | MASVS-AUTH | 1 | AUTH-09 |
| MASWE-0026 | Network Traffic Not Encrypted | MASVS-NETWORK | 3 | NETWORK-01, NETWORK-02, NETWORK-03 |
| MASWE-0027 | Insecure Certificate Validation | MASVS-NETWORK | 2 | NETWORK-04, NETWORK-05 |
| MASWE-0028 | Insecure Identity Pinning | MASVS-NETWORK | 1 | NETWORK-06 |
| MASWE-0029 | Insecure Deep Links | MASVS-PLATFORM | 2 | PLATFORM-01, PLATFORM-02 |
| MASWE-0030 | Improper Use of the Clipboard | MASVS-PLATFORM | 1 | PLATFORM-03 |
| MASWE-0031 | Allowing Untrusted App Extensions | MASVS-PLATFORM | 1 | PLATFORM-04 |
| MASWE-0032 | Insecure Intents | MASVS-PLATFORM | 1 | PLATFORM-07 |
| MASWE-0033 | Sensitive Native Functionality Exposed in WebViews | MASVS-PLATFORM | 1 | PLATFORM-08 |
| MASWE-0034 | WebViews Allow Access to Local Resources with Untrusted Content | MASVS-PLATFORM | 2 | PLATFORM-08, PLATFORM-09 |
| MASWE-0035 | WebViews Loading Untrusted Content | MASVS-PLATFORM | 1 | PLATFORM-10 |
| MASWE-0036 | Unnecessary Exposure of Sensitive Data via the User Interface | MASVS-PLATFORM | 3 | PLATFORM-03, PLATFORM-11, PLATFORM-15 |
| MASWE-0037 | Unnecessary Exposure of Sensitive Data via Notifications | MASVS-PLATFORM | 1 | PLATFORM-12 |
| MASWE-0038 | Insufficient Protection of Sensitive Data from Screenshots or Screen Recordings | MASVS-PLATFORM | 2 | PLATFORM-13, PLATFORM-14 |
| MASWE-0039 | App Vulnerable to Overlay Attacks | MASVS-PLATFORM | 1 | PLATFORM-15 |
| MASWE-0040 | Sensitive Data Leaked via Accessibility Services | MASVS-PLATFORM | 1 | PLATFORM-16 |
| MASWE-0041 | Running on a Recent Platform Version Not Ensured | MASVS-CODE | 1 | CODE-01 |
| MASWE-0042 | Latest Platform Version Not Targeted | MASVS-CODE | 2 | CODE-02, CODE-03 |
| MASWE-0043 | Enforced Updating Not Implemented | MASVS-CODE | 1 | CODE-04 |
| MASWE-0044 | Dependencies with Known Vulnerabilities | MASVS-CODE | 1 | CODE-05 |
| MASWE-0045 | Compiler-Provided Security Features Not Used | MASVS-CODE | 1 | CODE-06 |
| MASWE-0046 | Use of Deprecated APIs or Functionality | MASVS-CODE | 1 | CODE-07 |
| MASWE-0047 | Using Non-Standard APIs for Security-Critical Functionality | MASVS-CODE | 1 | CODE-08 |
| MASWE-0048 | Malicious Code Included in the App | MASVS-CODE | 1 | CODE-09 |
| MASWE-0049 | Unsafe Dynamic Code Loading | MASVS-CODE | 1 | CODE-10 |
| MASWE-0050 | Unsafe Handling of Untrusted Data | MASVS-CODE | 2 | CODE-11, CODE-12 |
| MASWE-0051 | Root/Jailbreak Detection Not Implemented | MASVS-RESILIENCE | 2 | RESILIENCE-01, RESILIENCE-02 |
| MASWE-0052 | App Virtualization Environment Detection Not Implemented | MASVS-RESILIENCE | 1 | RESILIENCE-03 |
| MASWE-0053 | Emulated or Virtual Device Detection Not Implemented | MASVS-RESILIENCE | 1 | RESILIENCE-04 |
| MASWE-0054 | Device Attestation Not Implemented | MASVS-RESILIENCE | 1 | RESILIENCE-05 |
| MASWE-0055 | Malware Detection Not Implemented | MASVS-RESILIENCE | 1 | RESILIENCE-06 |
| MASWE-0056 | App Attestation Not Implemented | MASVS-RESILIENCE | 2 | RESILIENCE-07, RESILIENCE-08 |
| MASWE-0057 | App Resources Integrity Not Verified | MASVS-RESILIENCE | 1 | RESILIENCE-09 |
| MASWE-0058 | Runtime Code Integrity Not Verified | MASVS-RESILIENCE | 1 | RESILIENCE-10 |
| MASWE-0059 | Code Obfuscation Not Implemented | MASVS-RESILIENCE | 1 | RESILIENCE-11 |
| MASWE-0060 | Resource Obfuscation Not Implemented | MASVS-RESILIENCE | 1 | RESILIENCE-12 |
| MASWE-0061 | Debug Artifacts Not Removed | MASVS-RESILIENCE | 1 | RESILIENCE-13 |
| MASWE-0062 | No Application-Level Payload Encryption | MASVS-RESILIENCE | 1 | RESILIENCE-14 |
| MASWE-0063 | Debug Mechanisms Not Disabled | MASVS-RESILIENCE | 3 | RESILIENCE-15, RESILIENCE-16, RESILIENCE-17 |
| MASWE-0064 | Debugger Detection Not Implemented | MASVS-RESILIENCE | 1 | RESILIENCE-18 |
| MASWE-0065 | Dynamic Analysis Tools Detection Not Implemented | MASVS-RESILIENCE | 1 | RESILIENCE-19 |
| MASWE-0066 | Inadequate Permission Management | MASVS-PRIVACY | 2 | PRIVACY-01, PRIVACY-02 |
| MASWE-0067 | Lack of Anonymization or Pseudonymisation Measures | MASVS-PRIVACY | 1 | PRIVACY-03 |
| MASWE-0068 | Incorrect Use of Identifiers for User Tracking | MASVS-PRIVACY | 1 | PRIVACY-04 |
| MASWE-0069 | Usage of Non-Privacy-Preserving Functionality | MASVS-PRIVACY | 1 | PRIVACY-05 |
| MASWE-0070 | Inadequate Awareness for Privacy Relevant Actions | MASVS-PRIVACY | 1 | PRIVACY-06 |
| MASWE-0071 | Inadequate Defaults for Privacy Relevant Actions | MASVS-PRIVACY | 1 | PRIVACY-07 |
| MASWE-0072 | Inadequate Privacy Policy | MASVS-PRIVACY | 1 | PRIVACY-08 |
| MASWE-0073 | Inadequate Data Collection Declarations | MASVS-PRIVACY | 2 | PRIVACY-09, PRIVACY-10 |
| MASWE-0074 | Inadequate Tracking Domains Declarations | MASVS-PRIVACY | 1 | PRIVACY-10 |
| MASWE-0075 | Non-Reproducible Builds | MASVS-PRIVACY | 1 | PRIVACY-11 |
| MASWE-0076 | Lack of Proper Data Management Controls | MASVS-PRIVACY | 1 | PRIVACY-12 |
| MASWE-0077 | Inadequate Data Visibility Controls | MASVS-PRIVACY | 1 | PRIVACY-13 |
| MASWE-0078 | Inadequate or Ambiguous User Consent Mechanisms | MASVS-PRIVACY | 1 | PRIVACY-14 |

### Mobile Top 10 2024 → 항목

| ID | 제목 | 항목 수 | 항목 ID |
|---|---|---|---|
| M1 | Improper Credential Usage | 15 | STORAGE-01, STORAGE-03, STORAGE-05, STORAGE-06, STORAGE-07, CRYPTO-02, CRYPTO-11, AUTH-02, AUTH-03, AUTH-04, AUTH-08, NETWORK-01, NETWORK-02, NETWORK-03, NETWORK-04 |
| M2 | Inadequate Supply Chain Security | 10 | STORAGE-06, CRYPTO-07, CODE-04, CODE-05, CODE-09, CODE-10, RESILIENCE-07, RESILIENCE-08, RESILIENCE-17, PRIVACY-11 |
| M3 | Insecure Authentication/Authorization | 13 | CRYPTO-12, AUTH-01, AUTH-02, AUTH-03, AUTH-04, AUTH-05, AUTH-06, AUTH-07, AUTH-08, AUTH-09, PLATFORM-05, RESILIENCE-09, PRIVACY-13 |
| M4 | Insufficient Input/Output Validation | 12 | PLATFORM-01, PLATFORM-02, PLATFORM-05, PLATFORM-06, PLATFORM-07, PLATFORM-08, PLATFORM-09, PLATFORM-10, CODE-10, CODE-11, CODE-12, RESILIENCE-09 |
| M5 | Insecure Communication | 10 | NETWORK-01, NETWORK-02, NETWORK-03, NETWORK-04, NETWORK-05, NETWORK-06, PLATFORM-10, PLATFORM-12, CODE-08, RESILIENCE-14 |
| M6 | Inadequate Privacy Controls | 22 | STORAGE-07, STORAGE-08, STORAGE-09, PLATFORM-03, PLATFORM-11, PLATFORM-12, PLATFORM-13, PLATFORM-14, PLATFORM-16, PRIVACY-01, PRIVACY-02, PRIVACY-03, PRIVACY-04, PRIVACY-05, PRIVACY-06, PRIVACY-07, PRIVACY-08, PRIVACY-09, PRIVACY-10, PRIVACY-12, PRIVACY-13, PRIVACY-14 |
| M7 | Insufficient Binary Protections | 21 | STORAGE-06, CRYPTO-07, RESILIENCE-01, RESILIENCE-02, RESILIENCE-03, RESILIENCE-04, RESILIENCE-05, RESILIENCE-06, RESILIENCE-07, RESILIENCE-08, RESILIENCE-09, RESILIENCE-10, RESILIENCE-11, RESILIENCE-12, RESILIENCE-13, RESILIENCE-14, RESILIENCE-15, RESILIENCE-16, RESILIENCE-17, RESILIENCE-18, RESILIENCE-19 |
| M8 | Security Misconfiguration | 31 | STORAGE-01, STORAGE-03, STORAGE-06, STORAGE-08, AUTH-01, NETWORK-01, NETWORK-02, NETWORK-05, PLATFORM-01, PLATFORM-02, PLATFORM-04, PLATFORM-05, PLATFORM-06, PLATFORM-07, PLATFORM-08, PLATFORM-09, PLATFORM-10, PLATFORM-15, CODE-01, CODE-02, CODE-03, CODE-04, CODE-06, CODE-07, CODE-08, RESILIENCE-13, RESILIENCE-15, RESILIENCE-16, RESILIENCE-17, PRIVACY-01, PRIVACY-02 |
| M9 | Insecure Data Storage | 17 | STORAGE-01, STORAGE-02, STORAGE-03, STORAGE-04, STORAGE-05, STORAGE-06, STORAGE-07, STORAGE-08, STORAGE-09, CRYPTO-13, AUTH-02, AUTH-08, PLATFORM-03, PLATFORM-11, PLATFORM-13, PLATFORM-14, PLATFORM-16 |
| M10 | Insufficient Cryptography | 18 | STORAGE-04, STORAGE-05, CRYPTO-01, CRYPTO-02, CRYPTO-03, CRYPTO-04, CRYPTO-05, CRYPTO-06, CRYPTO-07, CRYPTO-08, CRYPTO-09, CRYPTO-10, CRYPTO-11, CRYPTO-12, CRYPTO-13, NETWORK-03, NETWORK-04, CODE-08 |

항목이 있다는 것은 휴대폰에서 볼 수 있는 부분을 점검한다는 뜻이다. 서버의 권한 확인(M3)과 입력 검증(M4), 개발·배포 과정의 공급망 관리(M2), 위조 앱의 유통 감시(M7), 클라우드와 백엔드 설정(M8), 서버의 키 관리(M10)는 이 도구로 확인할 수 없으므로 서버 점검과 담당자 확인이 따로 필요하다.

<a id="covers"></a>

## 플랫폼 상세 점검 코드 → 항목

docs/SPEC.md 4절의 플랫폼 상세 점검 코드 28개. 체크리스트 항목의 `covers` 필드(로드 시 `covers:<코드>` 태그)로 매핑한다.

| 코드 | 내용 | 항목 수 | 항목 ID |
|---|---|---|---|
| COMMON-01 | 하드코딩 시크릿/API 키/자격증명 (APK/IPA 디컴파일·strings 분석) | 1 | STORAGE-06 |
| COMMON-02 | 민감 데이터 평문 저장 (SharedPreferences/UserDefaults, SQLite, 파일) | 2 | STORAGE-01, STORAGE-03 |
| COMMON-03 | 로그·크래시 리포트·클립보드·스크린샷/백그라운드 스냅샷 민감정보 노출 | 4 | STORAGE-07, PLATFORM-03, PLATFORM-13, PLATFORM-14 |
| COMMON-04 | 약한 암호 알고리즘(MD5, SHA1, DES, RC4, ECB) 및 하드코딩 키/IV | 3 | CRYPTO-01, CRYPTO-02, CRYPTO-04 |
| COMMON-05 | TLS 1.2 이상 강제, 인증서 검증 비활성화, Certificate Pinning 구현 및 우회 가능성 | 3 | NETWORK-03, NETWORK-04, NETWORK-06 |
| COMMON-06 | 인증·세션 관리 (토큰 저장 위치, 만료, 갱신, 서버 측 인가) | 2 | AUTH-02, AUTH-08 |
| COMMON-07 | 입력값 검증 (로컬 DB, WebView, Intent/URL Scheme) | 5 | PLATFORM-01, PLATFORM-02, PLATFORM-10, CODE-11, CODE-12 |
| COMMON-08 | 서드파티 SDK·라이브러리 SCA (알려진 취약점, 악성 여부) | 1 | CODE-05 |
| COMMON-09 | 디버그 빌드 설정 잔존 | 3 | RESILIENCE-13, RESILIENCE-15, RESILIENCE-17 |
| COMMON-10 | 프라이버시 정책·스토어 선언과 실제 동작 일치 | 2 | PRIVACY-08, PRIVACY-09 |
| AND-01 | AndroidManifest.xml: exported 명시·보호, allowBackup/dataExtractionRules, debuggable, networkSecurityConfig | 2 | STORAGE-08, NETWORK-01 |
| AND-02 | Network Security Config: cleartextTrafficPermitted, 사용자 인증서 신뢰, pin-set | 3 | NETWORK-01, NETWORK-05, NETWORK-06 |
| AND-03 | Android Keystore 사용 및 키 접근 제한 | 3 | STORAGE-04, CRYPTO-09, CRYPTO-12 |
| AND-04 | Content Provider/Activity/Service/Broadcast Receiver 노출 및 권한 검증 | 2 | AUTH-01, PLATFORM-05 |
| AND-05 | FileProvider 경로 제한 | 1 | PLATFORM-06 |
| AND-06 | WebView 설정 (setAllowFileAccess, JavaScript Interface 등) | 3 | PLATFORM-08, PLATFORM-09, PLATFORM-10 |
| AND-07 | Play Integrity API(SafetyNet) 사용 및 서버 측 검증 | 2 | RESILIENCE-05, RESILIENCE-07 |
| AND-08 | 루트 탐지·에뮬레이터 탐지·난독화(R8/ProGuard) | 3 | RESILIENCE-01, RESILIENCE-04, RESILIENCE-11 |
| AND-09 | targetSdkVersion 최신성 | 1 | CODE-02 |
| IOS-01 | Keychain 접근성 클래스 (kSecAttrAccessibleWhenUnlockedThisDeviceOnly 등) | 1 | STORAGE-05 |
| IOS-02 | Data Protection Class (NSFileProtectionComplete 등) | 1 | STORAGE-02 |
| IOS-03 | ATS 활성화 및 NSAllowsArbitraryLoads | 1 | NETWORK-02 |
| IOS-04 | 릴리즈 빌드 get-task-allow entitlement 부재 | 1 | RESILIENCE-17 |
| IOS-05 | URL Scheme / Universal Links 보안 | 1 | PLATFORM-02 |
| IOS-06 | App Attest(DeviceCheck) 사용 및 서버 측 검증 | 1 | RESILIENCE-08 |
| IOS-07 | Privacy Manifest 및 Required Reason API 선언 일치 | 1 | PRIVACY-10 |
| IOS-08 | 백그라운드 스냅샷 마스킹 (UIApplicationUserDidTakeScreenshotNotification 등) | 1 | PLATFORM-14 |
| IOS-09 | 탈옥 탐지 구현 | 1 | RESILIENCE-02 |

## 출처 고지

MASVS·MASWE·MASTG 는 OWASP MAS 프로젝트의 저작물(CC BY-SA 4.0)이다. 이 체크리스트는 표준의 ID 와 제목, 내용을 줄여 한국어로 옮긴 글을 담으며 같은 조건(CC BY-SA 4.0)으로 배포한다. 출처와 판은 저장소의 NOTICE 에 있다.
약점과 시험의 색인은 OWASP/maswe main 의 2026-12-08 판, OWASP/mastg master 의 2026-12-21 판(커밋 eecafad)과 대조했다. 시험이 가리키는 약점의 번호는 MASWE v1.0.0 을 따르므로 MASTG v2.0.0 태그의 본문에 적힌 번호와 다를 수 있다.
