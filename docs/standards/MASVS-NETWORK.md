# MASVS-NETWORK 표준 요약 (MASWE v1.0.0 / MASTG v2.0.0)

자동 생성 문서. 출처: OWASP/maswe, OWASP/mastg 저장소 프론트매터 (CC BY-SA 4.0).

## MASVS v2.1.0 컨트롤

- MASVS-NETWORK-1: 모든 네트워크 트래픽을 현재 모범 사례에 따라 보호한다.
- MASVS-NETWORK-2: 개발자가 제어하는 모든 원격 엔드포인트에 대해 Identity Pinning 을 수행한다.

## MASWE 약점 (3개)

### MASWE-0026 - Network Traffic Not Encrypted

- 플랫폼: android, ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-NETWORK-1 / CWE: 319
- 요구사항: The app encrypts all network traffic.
- 개요: This weakness occurs when an app transmits data over the network in cleartext, i.e. without encryption, making it accessible to anyone able to monitor the network channel.

- MASTG v2 테스트:
  - MASTG-TEST-0217 [android; static, code] Insecure TLS Protocols Explicitly Allowed in Code
  - MASTG-TEST-0218 [android; dynamic, network] Insecure TLS Protocols in Network Traffic
  - MASTG-TEST-0233 [android; static, code] Hardcoded HTTP URLs
  - MASTG-TEST-0235 [android; static, code] Android App Configurations Allowing Cleartext Traffic
  - MASTG-TEST-0236 [network; dynamic, network] Cleartext Traffic Observed on the Network
  - MASTG-TEST-0237 [android; static, code] Cross-Platform Framework Configurations Allowing Cleartext Traffic
  - MASTG-TEST-0238 [android; dynamic, hooks] Runtime Use of Network APIs Transmitting Cleartext Traffic
  - MASTG-TEST-0239 [android; static, code] Using low-level APIs (e.g. Socket) to set up a custom HTTP connection
  - MASTG-TEST-0321 [ios; static, code] Hardcoded HTTP URLs
  - MASTG-TEST-0322 [ios; static, code, manual] App Transport Security Configurations Allowing Cleartext Traffic
  - MASTG-TEST-0323 [ios; static, code, manual] Uses of Low-Level Networking APIs for Cleartext Traffic
  - MASTG-TEST-0342 [ios; static, code] References to Weak ATS TLS Policy Exceptions in Info.plist
  - MASTG-TEST-0343 [ios; static, code, manual] URLSession TLS Protocol Configuration
  - MASTG-TEST-0344 [ios; static, code, manual] Network.framework TLS Protocol Configuration
  - MASTG-TEST-0345 [ios; static, code, manual] Embedded or Third-party TLS Stack Configuration
  - MASTG-TEST-0348 [ios; dynamic, network] Insecure TLS Protocols in Network Traffic

### MASWE-0027 - Insecure Certificate Validation

- 플랫폼: android, ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-NETWORK-1 / CWE: 295, 297
- 요구사항: The app validates certificates for all network traffic.
- 개요: This weakness occurs when an app does not properly validate TLS certificates during secure communication, accepting invalid, expired, self-signed, or untrusted certificates without appropriate verification.

- MASTG v2 테스트:
  - MASTG-TEST-0234 [android; static, code] Missing Implementation of Server Hostname Verification with SSLSockets
  - MASTG-TEST-0282 [android; static, code, manual] Unsafe Custom Trust Evaluation
  - MASTG-TEST-0283 [android; static, code, manual] Incorrect Implementation of Server Hostname Verification
  - MASTG-TEST-0284 [android; static, code, manual] Incorrect SSL Error Handling in WebViews
  - MASTG-TEST-0285 [android; static, code] Outdated Android Version Allowing Trust in User-Provided CAs
  - MASTG-TEST-0286 [android; static, code] Network Security Configuration Allowing Trust in User-Provided CAs
  - MASTG-TEST-0295 [android; static, code] GMS Security Provider Not Updated
  - MASTG-TEST-0396 [ios; static, code, manual] References to URLSessionDelegate Bypassing Certificate Validation
  - MASTG-TEST-0397 [ios; static, code, manual] References to WKNavigationDelegate Bypassing Certificate Validation

### MASWE-0028 - Insecure Identity Pinning

- 플랫폼: android, ios / 프로파일: L2, EUDIW
- MASVS: MASVS-NETWORK-2 / CWE: 295
- 요구사항: The app correctly implements identity pinning.
- 개요: This weakness occurs when identity pinning (also known as certificate pinning, public key pinning, or TLS pinning) is not implemented, or is implemented incorrectly, so the app cannot guarantee that it only communicates with servers presenting a specific, pre-determined cryptographic identity.

- MASTG v2 테스트:
  - MASTG-TEST-0242 [android; static, code] Missing Certificate Pinning in Network Security Configuration
  - MASTG-TEST-0243 [android; static, code] Expired Certificate Pins in the Network Security Configuration
  - MASTG-TEST-0244 [network; dynamic, network] Missing Certificate Pinning in Network Traffic
  - MASTG-TEST-0385 [ios; static] Missing Certificate Pinning in ATS

## 레거시 MASTG v1 테스트 (deprecated, 참고용)

- MASTG-TEST-0019 [android] Testing Data Encryption on the Network (MASVS MASVS-NETWORK-1; 대체: MASTG-TEST-0233, MASTG-TEST-0234, MASTG-TEST-0235, MASTG-TEST-0236, MASTG-TEST-0237, MASTG-TEST-0238, MASTG-TEST-0239)
- MASTG-TEST-0020 [android] Testing the TLS Settings (MASVS MASVS-NETWORK-1; 대체: MASTG-TEST-0217, MASTG-TEST-0218)
- MASTG-TEST-0021 [android] Testing Endpoint Identify Verification (MASVS MASVS-NETWORK-1; 대체: MASTG-TEST-0282, MASTG-TEST-0283, MASTG-TEST-0284, MASTG-TEST-0285, MASTG-TEST-0286)
- MASTG-TEST-0023 [android] Testing the Security Provider (MASVS MASVS-NETWORK-1; 대체: MASTG-TEST-0295)
- MASTG-TEST-0065 [ios] Testing Data Encryption on the Network (MASVS MASVS-NETWORK-1; 대체: MASTG-TEST-0321, MASTG-TEST-0322, MASTG-TEST-0236)
- MASTG-TEST-0066 [ios] Testing the TLS Settings (MASVS MASVS-NETWORK-1; 대체: MASTG-TEST-0342, MASTG-TEST-0343, MASTG-TEST-0344, MASTG-TEST-0345, MASTG-TEST-0348)
- MASTG-TEST-0067 [ios] Testing Endpoint Identity Verification (MASVS MASVS-NETWORK-1; 대체: MASTG-TEST-0322, MASTG-TEST-0342, MASTG-TEST-0396, MASTG-TEST-0397)
- MASTG-TEST-0022 [android] Testing Custom Certificate Stores and Certificate Pinning (MASVS MASVS-NETWORK-2; 대체: MASTG-TEST-0242, MASTG-TEST-0243, MASTG-TEST-0244)
- MASTG-TEST-0068 [ios] Testing Custom Certificate Stores and Certificate Pinning (MASVS MASVS-NETWORK-2; 대체: MASTG-TEST-0385)
