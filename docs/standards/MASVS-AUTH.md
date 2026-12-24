# MASVS-AUTH 표준 요약 (MASWE v1.0.0 / MASTG v2.0.0)

자동 생성 문서. 출처: OWASP/maswe, OWASP/mastg 저장소 프론트매터 (CC BY-SA 4.0).

## MASVS v2.1.0 컨트롤

- MASVS-AUTH-1: 안전한 인증·인가 프로토콜을 사용하고 관련 모범 사례를 따른다.
- MASVS-AUTH-2: 로컬 인증을 플랫폼 모범 사례에 따라 안전하게 수행한다.
- MASVS-AUTH-3: 민감 작업에 추가 인증을 적용한다.

## MASWE 약점 (8개)

### MASWE-0018 - Lack of Authentication or Authorization on App Components

- 플랫폼: android, ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-AUTH-1, MASVS-PLATFORM-1, MASVS-STORAGE-2 / CWE: 306, 749, 862, 863, 923, 926, 939, 940
- 요구사항: The app enforces authentication and authorization on its components.
- 개요: This weakness occurs when app components that expose functionality or data do not enforce proper authentication or authorization on their callers.

- MASTG v2 테스트:
  - MASTG-TEST-0355 [android; static, config, manual] References to Unauthorized Database Access through Content Providers
  - MASTG-TEST-0356 [android; dynamic, filesystem, manual] Runtime Verification of Unauthorized Database Access through Content Providers
  - MASTG-TEST-0357 [android; static, config, code, manual] References to Oversharing of File-Based Content Providers
  - MASTG-TEST-0364 [android; static, config, code, manual] Exported And Unprotected Activities That Expose Sensitive Functionality
  - MASTG-TEST-0365 [android; static, config, code, manual] Exported And Unprotected Services That Expose Sensitive Functionality
  - MASTG-TEST-0366 [android; static, config, code, manual] Exported And Unprotected Broadcast Receivers That Expose Sensitive Functionality

### MASWE-0019 - Lack of Auto-fill Support for Credential Providers

- 플랫폼: android, ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-AUTH-1, MASVS-AUTH-3 / CWE: 287, 522
- 요구사항: The app enables auto-fill support for credential providers.
- 개요: This weakness occurs when an app does not support the platform's auto-fill and credential-management mechanisms, pushing users toward insecure workarounds such as copying and pasting credentials between apps.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0020 - Local Authentication Can Be Bypassed

- 플랫폼: android, ios / 프로파일: L2, EUDIW
- MASVS: MASVS-AUTH-2, MASVS-CRYPTO-2 / CWE: 285, 287, 312, 319, 326, 602, 603, 863, 922
- 요구사항: The app implements local authentication securely.
- 개요: This weakness occurs when local authentication, such as biometrics, device credentials, or a custom app PIN, can be bypassed because it is implemented as an event-bound check rather than being cryptographically tied to a protected resource.

- MASTG v2 테스트:
  - MASTG-TEST-0266 [ios; static, code] References to APIs for Event-Bound Biometric Authentication
  - MASTG-TEST-0267 [ios; dynamic, hooks] Runtime Use Of Event-Bound Biometric Authentication
  - MASTG-TEST-0327 [android; static, code] References to APIs for Event-Bound Biometric Authentication
  - MASTG-TEST-0329 [android; static, code] References to APIs Enforcing Authentication without Explicit User Action
  - MASTG-TEST-0330 [android; static, code] References to APIs for Keys used in Biometric Authentication with Extended Validity Duration

### MASWE-0021 - Fallback to Non-biometric Credentials Allowed for Sensitive Transactions

- 플랫폼: android, ios / 프로파일: L2, EUDIW
- MASVS: MASVS-AUTH-2 / CWE: 288, 287
- 요구사항: The app does not allow fallback to non-biometric credentials for sensitive transactions.
- 개요: This weakness occurs when authentication for a sensitive transaction can silently fall back from biometrics to a weaker device credential such as a PIN, pattern, or password.

- MASTG v2 테스트:
  - MASTG-TEST-0268 [ios; static, code] References to APIs Allowing Fallback to Non-Biometric Authentication
  - MASTG-TEST-0269 [ios; dynamic, hooks] Runtime Use Of APIs Allowing Fallback to Non-Biometric Authentication
  - MASTG-TEST-0326 [android; static, code] References to APIs Allowing Fallback to Non-Biometric Authentication

### MASWE-0022 - Crypto Keys Not Invalidated on New Biometric Enrollment

- 플랫폼: android, ios / 프로파일: L2, EUDIW
- MASVS: MASVS-AUTH-2, MASVS-CRYPTO-2 / CWE: 287, 522
- 요구사항: The app invalidates keys after any enrollment of new biometric data.
- 개요: This weakness occurs when cryptographic keys gated by biometric authentication remain valid after the set of enrolled biometrics changes.

- MASTG v2 테스트:
  - MASTG-TEST-0270 [ios; static, code] References to APIs Detecting Biometric Enrollment Changes
  - MASTG-TEST-0271 [ios; dynamic, hooks] Runtime Use Of APIs Detecting Biometric Enrollment Changes
  - MASTG-TEST-0328 [android; static, code] References to APIs Detecting Biometric Enrollment Changes

### MASWE-0023 - Step-Up Authentication Not Implemented for Sensitive Actions

- 플랫폼: android, ios / 프로파일: L2, EUDIW
- MASVS: MASVS-AUTH-3, MASVS-PLATFORM-3 / CWE: 306
- 요구사항: The app enforces step-up authentication before granting access to sensitive functionality.
- 개요: This weakness occurs when an app allows sensitive actions to be performed within an already authenticated session without requiring the user to re-confirm their identity.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0024 - Sensitive Data Accessible After Session Termination

- 플랫폼: android, ios / 프로파일: L2, EUDIW
- MASVS: MASVS-AUTH-3 / CWE: 285, 287, 613
- 요구사항: The app makes sensitive data inaccessible after session termination.
- 개요: This weakness occurs when sensitive data or an authenticated session remains accessible after the session should have ended, whether through explicit logout, a timeout, or a contextual state change.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0025 - Lack of Non-Repudiation for Critical Actions

- 플랫폼: android, ios / 프로파일: L2, EUDIW
- MASVS: MASVS-AUTH-3 / CWE: 451, 778
- 요구사항: The app ensures non-repudiation for critical actions.
- 개요: This weakness occurs when critical actions, such as confirming a payment or a high-value transaction, can be approved without a trusted confirmation path that produces cryptographic evidence of what the user actually saw and approved.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

## 레거시 MASTG v1 테스트 (deprecated, 참고용)

- MASTG-TEST-0017 [android] Testing Confirm Credentials (MASVS MASVS-AUTH-2; 대체: MASTG-TEST-0327, MASTG-TEST-0330)
- MASTG-TEST-0018 [android] Testing Biometric Authentication (MASVS MASVS-AUTH-2; 대체: MASTG-TEST-0326, MASTG-TEST-0327, MASTG-TEST-0328, MASTG-TEST-0329, MASTG-TEST-0330)
- MASTG-TEST-0064 [ios] Testing Biometric Authentication (MASVS MASVS-AUTH-2; 대체: MASTG-TEST-0266, MASTG-TEST-0267, MASTG-TEST-0268, MASTG-TEST-0269, MASTG-TEST-0270, MASTG-TEST-0271)
