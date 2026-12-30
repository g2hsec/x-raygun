# MASVS-CODE 표준 요약 (MASWE v1.0.0 / MASTG v2.0.0)

자동 생성 문서. 출처: OWASP/maswe, OWASP/mastg 저장소 프론트매터 (CC BY-SA 4.0).

## MASVS v2.1.0 컨트롤

- MASVS-CODE-1: 최신 플랫폼 버전을 요구한다.
- MASVS-CODE-2: 앱 업데이트를 강제하는 메커니즘이 있다.
- MASVS-CODE-3: 알려진 취약점이 없는 소프트웨어 컴포넌트만 사용한다.
- MASVS-CODE-4: 신뢰할 수 없는 모든 입력을 검증·정제한다.

## MASWE 약점 (10개)

### MASWE-0041 - Running on a Recent Platform Version Not Ensured

- 플랫폼: android, ios / 프로파일: L2, EUDIW
- MASVS: MASVS-CODE-1 / CWE: 451, 693, 1104, 1357
- 요구사항: The app detects if it is running on an unsupported OS version and reacts appropriately.
- 개요: This weakness occurs when an app does not ensure that it runs on a sufficiently recent platform version, e.g. via `minSdkVersion` on Android or `MinimumOSVersion` on iOS.

- MASTG v2 테스트:
  - MASTG-TEST-0245 [android; static, code] References to Platform Version APIs

### MASWE-0042 - Latest Platform Version Not Targeted

- 플랫폼: android, ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-CODE-1 / CWE: 693, 1357
- 요구사항: The app targets the latest platform version.
- 개요: This weakness occurs when an app does not target the latest platform version, missing the newest platform-enforced security protections and behavior changes.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0043 - Enforced Updating Not Implemented

- 플랫폼: android, ios / 프로파일: L2, EUDIW
- MASVS: MASVS-CODE-2 / CWE: 602, 693
- 요구사항: The app detects if it must be updated and reacts appropriately.
- 개요: This weakness occurs when an app has no mechanism to force users to update to a more secure version after a critical vulnerability has been remediated.

- MASTG v2 테스트:
  - MASTG-TEST-0382 [android; dynamic, network, hooks, manual] Runtime Use of Enforced Updating APIs
  - MASTG-TEST-0383 [ios; static, code, manual] References to Enforced Updating APIs
  - MASTG-TEST-0384 [ios; dynamic, network, hooks, manual] Runtime Use of Enforced Updating APIs
  - MASTG-TEST-0392 [android; static, code, manual] References to Enforced Updating APIs

### MASWE-0044 - Dependencies with Known Vulnerabilities

- 플랫폼: android, ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-CODE-3 / CWE: 1395, 1357
- 요구사항: The app's third-party components are regularly checked for known vulnerabilities.
- 개요: This weakness occurs when an app includes third-party libraries, software development kits (SDKs), or frameworks that contain publicly known vulnerabilities.

- MASTG v2 테스트:
  - MASTG-TEST-0272 [android; static, code] Identify Dependencies with Known Vulnerabilities in the Android Project
  - MASTG-TEST-0273 [ios; static, code] Identify Dependencies with Known Vulnerabilities by Scanning Dependency Managers Artifacts
  - MASTG-TEST-0274 [android; static, developer] Dependencies with Known Vulnerabilities in the App's SBOM
  - MASTG-TEST-0275 [ios; static, developer] Dependencies with Known Vulnerabilities in the App's SBOM

### MASWE-0045 - Compiler-Provided Security Features Not Used

- 플랫폼: android, ios / 프로파일: L2, EUDIW
- MASVS: MASVS-CODE-3, MASVS-CODE-4 / CWE: 
- 요구사항: The app uses the compiler-provided security features of the platform.
- 개요: This weakness occurs when an app's native code is built without the exploit-mitigation features that compilers and toolchains provide.

- MASTG v2 테스트:
  - MASTG-TEST-0222 [android; static, code] Position Independent Code (PIC) Not Enabled
  - MASTG-TEST-0223 [android; static, code] Stack Canaries Not Enabled
  - MASTG-TEST-0228 [ios; static, code] Position Independent Code (PIC) not Enabled
  - MASTG-TEST-0229 [ios; static, code] Stack Canaries Not enabled
  - MASTG-TEST-0230 [ios; static, code] Automatic Reference Counting (ARC) not enabled

### MASWE-0046 - Use of Deprecated APIs or Functionality

- 플랫폼: android, ios / 프로파일: L2, EUDIW
- MASVS: MASVS-CODE-3, MASVS-CRYPTO-2 / CWE: 327, 477, 522
- 요구사항: The app does not use deprecated APIs or functionality.
- 개요: This weakness occurs when an app relies on deprecated APIs or functionality that are no longer maintained, may lack security fixes, or have been superseded by safer alternatives.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0047 - Using Non-Standard APIs for Security-Critical Functionality

- 플랫폼: android, ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-CODE-3, MASVS-AUTH-1, MASVS-CRYPTO-1, MASVS-NETWORK-1 / CWE: 287, 326, 327, 1240
- 요구사항: The app uses standard APIs for security-critical functionality.
- 개요: This weakness occurs when security-critical functionality, such as cryptography, networking and TLS, DNS resolution, or authentication, is implemented with custom code or unproven components instead of platform-provided APIs or established, peer-reviewed libraries.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0048 - Malicious Code Included in the App

- 플랫폼: android, ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-CODE-3 / CWE: 506, 507, 511
- 요구사항: The app package does not contain malicious code.
- 개요: This weakness occurs when an app ships with malicious code, introduced either intentionally by an insider or unintentionally through a compromised dependency, SDK, build tool, or other supply-chain attack.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0049 - Unsafe Dynamic Code Loading

- 플랫폼: android, ios / 프로파일: L2, EUDIW
- MASVS: MASVS-CODE-4 / CWE: 494
- 요구사항: The app loads dynamic code safely from trusted sources.
- 개요: This weakness occurs when an app loads and executes code resolved at runtime without verifying its source and integrity.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0050 - Unsafe Handling of Untrusted Data

- 플랫폼: android, ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-CODE-4 / CWE: 20, 22, 73, 89, 116, 345, 348, 349, 502, 611, 924, 1427
- 요구사항: The app securely handles untrusted data.
- 개요: This weakness occurs when data originating outside the app's trust boundary reaches a sensitive sink without being validated, sanitized, or safely parsed.

- MASTG v2 테스트:
  - MASTG-TEST-0337 [android; static, code] References to Object Deserialization of Untrusted Data
  - MASTG-TEST-0339 [android; static, code] SQL Injection in Content Providers
  - MASTG-TEST-0375 [android; dynamic, hooks, manual] Missing Validation of Data Returned from Implicit Intents
  - MASTG-TEST-0386 [ios; static, code, manual] References to Object Deserialization of Untrusted Data

## 레거시 MASTG v1 테스트 (deprecated, 참고용)

- MASTG-TEST-0036 [android] Testing Enforced Updating (MASVS MASVS-CODE-2; 대체: MASTG-TEST-0392, MASTG-TEST-0382)
- MASTG-TEST-0080 [ios] Testing Enforced Updating (MASVS MASVS-CODE-2; 대체: MASTG-TEST-0383, MASTG-TEST-0384)
- MASTG-TEST-0042 [android] Checking for Weaknesses in Third Party Libraries (MASVS MASVS-CODE-3; 대체: MASTG-TEST-0272, MASTG-TEST-0274)
- MASTG-TEST-0085 [ios] Checking for Weaknesses in Third Party Libraries (MASVS MASVS-CODE-3; 대체: MASTG-TEST-0273, MASTG-TEST-0275)
- MASTG-TEST-0002 [android] Testing Local Storage for Input Validation (MASVS MASVS-CODE-4; 대체: MASTG-TEST-0338)
- MASTG-TEST-0025 [android] Testing for Injection Flaws (MASVS MASVS-CODE-4; 대체: MASTG-TEST-0339)
- MASTG-TEST-0026 [android] Testing Implicit Intents (MASVS MASVS-CODE-4; 대체: MASTG-TEST-0372, MASTG-TEST-0374, MASTG-TEST-0375)
- MASTG-TEST-0027 [android] Testing for URL Loading in WebViews (MASVS MASVS-CODE-4; 대체: MASTG-TEST-0398, MASTG-TEST-0399, MASTG-TEST-0400)
- MASTG-TEST-0034 [android] Testing Object Persistence (MASVS MASVS-CODE-4; 대체: MASTG-TEST-0337)
- MASTG-TEST-0043 [android] Memory Corruption Bugs (MASVS MASVS-CODE-4; 대체: -)
- MASTG-TEST-0044 [android] Make Sure That Free Security Features Are Activated (MASVS MASVS-CODE-4; 대체: MASTG-TEST-0222, MASTG-TEST-0223)
- MASTG-TEST-0079 [ios] Testing Object Persistence (MASVS MASVS-CODE-4; 대체: MASTG-TEST-0386, MASTG-TEST-0302)
- MASTG-TEST-0086 [ios] Memory Corruption Bugs (MASVS MASVS-CODE-4; 대체: -)
- MASTG-TEST-0087 [ios] Make Sure That Free Security Features Are Activated (MASVS MASVS-CODE-4; 대체: MASTG-TEST-0228, MASTG-TEST-0229, MASTG-TEST-0230)
