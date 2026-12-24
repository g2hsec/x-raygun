# MASVS-RESILIENCE 표준 요약 (MASWE v1.0.0 / MASTG v2.0.0)

자동 생성 문서. 출처: OWASP/maswe, OWASP/mastg 저장소 프론트매터 (CC BY-SA 4.0).

## MASVS v2.1.0 컨트롤

- MASVS-RESILIENCE-1: 플랫폼 무결성을 검증한다.
- MASVS-RESILIENCE-2: 변조 방지 메커니즘을 구현한다.
- MASVS-RESILIENCE-3: 정적 분석 방지 메커니즘을 구현한다.
- MASVS-RESILIENCE-4: 동적 분석 방지 기법을 구현한다.

## MASWE 약점 (15개)

### MASWE-0051 - Root/Jailbreak Detection Not Implemented

- 플랫폼: android, ios / 프로파일: R, EUDIW
- MASVS: MASVS-RESILIENCE-1, MASVS-RESILIENCE-4 / CWE: 1326
- 요구사항: The app detects if it runs on a rooted/jailbroken device and reacts appropriately.
- 개요: This weakness occurs when an app does not implement effective techniques to detect whether the device it runs on is rooted or jailbroken.

- MASTG v2 테스트:
  - MASTG-TEST-0240 [ios; static, code] Jailbreak Detection in Code
  - MASTG-TEST-0241 [ios; dynamic, hooks] Runtime Use of Jailbreak Detection Techniques
  - MASTG-TEST-0324 [android; static, code] References to Root Detection Mechanisms
  - MASTG-TEST-0325 [android; dynamic, hooks] Runtime Use of Root Detection Techniques

### MASWE-0052 - App Virtualization Environment Detection Not Implemented

- 플랫폼: android, ios / 프로파일: R, EUDIW
- MASVS: MASVS-RESILIENCE-1 / CWE: 693
- 요구사항: The app detects when it is running inside an app-virtualization environment.
- 개요: This weakness occurs when an app does not detect that it is running inside an app-virtualization or cloning environment.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0053 - Emulated or Virtual Device Detection Not Implemented

- 플랫폼: android, ios / 프로파일: R, EUDIW
- MASVS: MASVS-RESILIENCE-1, MASVS-RESILIENCE-4 / CWE: 
- 요구사항: The app detects when it is running in an emulated or virtual device environment.
- 개요: This weakness occurs when an app does not implement effective techniques to detect that it is running in an emulator or virtual device.

- MASTG v2 테스트:
  - MASTG-TEST-0351 [android; dynamic, hooks] Runtime Use of Emulator Detection Techniques
  - MASTG-TEST-0367 [ios; dynamic] Runtime Use of Virtual Device Detection Techniques

### MASWE-0054 - Device Attestation Not Implemented

- 플랫폼: android, ios / 프로파일: R, EUDIW
- MASVS: MASVS-RESILIENCE-1 / CWE: 
- 요구사항: The app implements device attestation.
- 개요: This weakness occurs when an app does not implement device attestation, so its backend cannot distinguish requests made from genuine, uncompromised devices from those coming from rooted, emulated, tampered, or automated environments.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0055 - Malware Detection Not Implemented

- 플랫폼: android, ios / 프로파일: R, EUDIW
- MASVS: MASVS-RESILIENCE-2 / CWE: 693
- 요구사항: The app detects attacks by malware.
- 개요: This weakness occurs when an app does not implement or integrate techniques to detect malware on the device or malicious apps and components that could target it.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0056 - App Attestation Not Implemented

- 플랫폼: android, ios / 프로파일: R, EUDIW
- MASVS: MASVS-RESILIENCE-2 / CWE: 347
- 요구사항: The app implements app attestation.
- 개요: This weakness occurs when an app does not provide its backend with server-verifiable attestation evidence about the app instance (e.g. app signature), or when the backend does not validate and enforce that evidence to determine whether the app has the expected identity and integrity state.

- MASTG v2 테스트:
  - MASTG-TEST-0220 [ios; static, code] Usage of Outdated Code Signature Format
  - MASTG-TEST-0224 [android; static, code] Usage of Insecure APK Signature Version
  - MASTG-TEST-0225 [android; static, code] Usage of Insecure APK Signature Key Size

### MASWE-0057 - App Resources Integrity Not Verified

- 플랫폼: android, ios / 프로파일: R, EUDIW
- MASVS: MASVS-RESILIENCE-2, MASVS-CODE-4 / CWE: 471
- 요구사항: The app verifies the integrity of its resources.
- 개요: This weakness occurs when an app does not verify that the resources it relies on have not been tampered with.

- MASTG v2 테스트:
  - MASTG-TEST-0338 [android; static, code, manual] References to Storage Integrity Check APIs
  - MASTG-TEST-0387 [ios; static, code, manual] References to Storage Integrity Check APIs

### MASWE-0058 - Runtime Code Integrity Not Verified

- 플랫폼: android, ios / 프로파일: R, EUDIW
- MASVS: MASVS-RESILIENCE-2 / CWE: 
- 요구사항: The app detects unauthorized changes to its code and execution flow at runtime.
- 개요: This weakness occurs when an app is running in an unsafe environment (rooted or jailbroken device) and does not verify the integrity of its own code at runtime, allowing in-memory patching, code injection, and hooking to go undetected.

- MASTG v2 테스트:
  - MASTG-TEST-0341 [android; dynamic, hooks] Runtime Use of Hook Detection Techniques
  - MASTG-TEST-0354 [ios; dynamic, hooks] Runtime Use of Hook Detection Techniques

### MASWE-0059 - Code Obfuscation Not Implemented

- 플랫폼: android, ios / 프로파일: R, EUDIW
- MASVS: MASVS-RESILIENCE-3 / CWE: 693
- 요구사항: The app implements code obfuscation.
- 개요: This weakness occurs when an app's code, particularly its security-relevant logic, ships without effective obfuscation, facilitating reverse engineering and static analysis.

- MASTG v2 테스트:
  - MASTG-TEST-0368 [android; static, code, manual] Insufficient Obfuscation of Security-Relevant Java/Kotlin Code
  - MASTG-TEST-0369 [android; static, package, manual] Insufficient Obfuscation of Security-Relevant Native Code
  - MASTG-TEST-0391 [ios; static, package, manual] Insufficient Obfuscation of Security-Relevant Native Code

### MASWE-0060 - Resource Obfuscation Not Implemented

- 플랫폼: android, ios / 프로파일: R, EUDIW
- MASVS: MASVS-RESILIENCE-3 / CWE: 693
- 요구사항: The app applies resource obfuscation to hinder reverse engineering.
- 개요: This weakness occurs when an app's resources and assets are left in clear, unprotected form, revealing how the app works and aiding reverse engineering.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0061 - Debug Artifacts Not Removed

- 플랫폼: android, ios / 프로파일: R, EUDIW
- MASVS: MASVS-RESILIENCE-3 / CWE: 489, 497, 540, 912, 1295
- 요구사항: The app does not contain debug artifacts.
- 개요: This weakness occurs when an app ships to production containing developer debug artifacts, such as verbose logging, testing utilities, debugging symbols, or leftover debug and test code.

- MASTG v2 테스트:
  - MASTG-TEST-0219 [ios; static, code] Testing for Debugging Symbols
  - MASTG-TEST-0263 [android; dynamic, logs] Logging of StrictMode Violations
  - MASTG-TEST-0264 [android; dynamic, hooks] Runtime Use of StrictMode APIs
  - MASTG-TEST-0265 [android; static, code] References to StrictMode APIs
  - MASTG-TEST-0288 [android; static, code] Debugging Symbols in Native Binaries
  - MASTG-TEST-0358 [ios; static, code] Implementation Details Exposure Through Logging APIs
  - MASTG-TEST-0359 [ios; dynamic, logs] Implementation Details Exposure in Logs

### MASWE-0062 - No Application-Level Payload Encryption

- 플랫폼: android, ios / 프로파일: R, EUDIW
- MASVS: MASVS-RESILIENCE-3, MASVS-NETWORK-1 / CWE: 319
- 요구사항: The app applies application-level payload encryption in addition to transport-layer encryption.
- 개요: This weakness occurs when an app relies solely on transport-layer encryption for its network traffic, without an additional layer of application-level payload encryption.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0063 - Debug Mechanisms Not Disabled

- 플랫폼: android, ios / 프로파일: R, EUDIW
- MASVS: MASVS-RESILIENCE-4, MASVS-PLATFORM-2 / CWE: 489
- 요구사항: The app disables debug mechanisms.
- 개요: This weakness occurs when the application has debug mechanisms enabled in production builds, allowing the usage of platform debuggers, or exposes embedded web or JavaScript content to developer inspection tools.

- MASTG v2 테스트:
  - MASTG-TEST-0226 [android; static, code] Debuggable Flag Enabled in the AndroidManifest
  - MASTG-TEST-0227 [android; static, code] Debugging Enabled for WebViews
  - MASTG-TEST-0261 [ios; static, code] Debuggable Entitlement Enabled in the entitlements.plist

### MASWE-0064 - Debugger Detection Not Implemented

- 플랫폼: android, ios / 프로파일: R, EUDIW
- MASVS: MASVS-RESILIENCE-4 / CWE: 
- 요구사항: The app detects debugger attachment at runtime and responds to protect sensitive operations.
- 개요: This weakness occurs when an app does not detect the presence of a debugger attached to it at runtime.

- MASTG v2 테스트:
  - MASTG-TEST-0352 [android; static, code, manual] References to Debugging Detection APIs
  - MASTG-TEST-0353 [android; dynamic, hooks, manual] Runtime Use of Debugging Detection APIs
  - MASTG-TEST-0401 [ios; static, code, manual] References to Debugging Detection APIs
  - MASTG-TEST-0402 [ios; dynamic, hooks, manual] Runtime Use of Debugging Detection APIs

### MASWE-0065 - Dynamic Analysis Tools Detection Not Implemented

- 플랫폼: android, ios / 프로파일: R, EUDIW
- MASVS: MASVS-RESILIENCE-4 / CWE: 
- 요구사항: The app detects dynamic analysis tools and responds to protect sensitive operations.
- 개요: This weakness occurs when an app does not detect the presence of dynamic instrumentation and hooking frameworks at runtime.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

## 레거시 MASTG v1 테스트 (deprecated, 참고용)

- MASTG-TEST-0045 [android] Testing Root Detection (MASVS MASVS-RESILIENCE-1; 대체: MASTG-TEST-0324, MASTG-TEST-0325)
- MASTG-TEST-0049 [android] Testing Emulator Detection (MASVS MASVS-RESILIENCE-1; 대체: MASTG-TEST-0351)
- MASTG-TEST-0088 [ios] Testing Jailbreak Detection (MASVS MASVS-RESILIENCE-1; 대체: MASTG-TEST-0240, MASTG-TEST-0241)
- MASTG-TEST-0092 [ios] Testing Emulator Detection (MASVS MASVS-RESILIENCE-1; 대체: MASTG-TEST-0367)
- MASTG-TEST-0038 [android] Making Sure that the App is Properly Signed (MASVS MASVS-RESILIENCE-2; 대체: MASTG-TEST-0224, MASTG-TEST-0225)
- MASTG-TEST-0047 [android] Testing File Integrity Checks (MASVS MASVS-RESILIENCE-2; 대체: MASTG-TEST-0338)
- MASTG-TEST-0050 [android] Testing Runtime Integrity Checks (MASVS MASVS-RESILIENCE-2; 대체: MASTG-TEST-0341)
- MASTG-TEST-0081 [ios] Making Sure that the App Is Properly Signed (MASVS MASVS-RESILIENCE-2; 대체: MASTG-TEST-0220)
- MASTG-TEST-0090 [ios] Testing File Integrity Checks (MASVS MASVS-RESILIENCE-2; 대체: MASTG-TEST-0387)
- MASTG-TEST-0040 [android] Testing for Debugging Symbols (MASVS MASVS-RESILIENCE-3; 대체: MASTG-TEST-0288)
- MASTG-TEST-0041 [android] Testing for Debugging Code and Verbose Error Logging (MASVS MASVS-RESILIENCE-3; 대체: MASTG-TEST-0263)
- MASTG-TEST-0051 [android] Testing Obfuscation (MASVS MASVS-RESILIENCE-3; 대체: MASTG-TEST-0368, MASTG-TEST-0369)
- MASTG-TEST-0083 [ios] Testing for Debugging Symbols (MASVS MASVS-RESILIENCE-3; 대체: MASTG-TEST-0219)
- MASTG-TEST-0084 [ios] Testing for Debugging Code and Verbose Error Logging (MASVS MASVS-RESILIENCE-3; 대체: MASTG-TEST-0358, MASTG-TEST-0359)
- MASTG-TEST-0093 [ios] Testing Obfuscation (MASVS MASVS-RESILIENCE-3; 대체: MASTG-TEST-0391)
- MASTG-TEST-0039 [android] Testing whether the App is Debuggable (MASVS MASVS-RESILIENCE-4; 대체: MASTG-TEST-0226, MASTG-TEST-0227)
- MASTG-TEST-0046 [android] Testing Anti-Debugging Detection (MASVS MASVS-RESILIENCE-4; 대체: MASTG-TEST-0352, MASTG-TEST-0353)
- MASTG-TEST-0048 [android] Testing Reverse Engineering Tools Detection (MASVS MASVS-RESILIENCE-4; 대체: MASTG-TEST-0341)
- MASTG-TEST-0082 [ios] Testing whether the App is Debuggable (MASVS MASVS-RESILIENCE-4; 대체: MASTG-TEST-0261)
- MASTG-TEST-0089 [ios] Testing Anti-Debugging Detection (MASVS MASVS-RESILIENCE-4; 대체: MASTG-TEST-0401, MASTG-TEST-0402)
- MASTG-TEST-0091 [ios] Testing Reverse Engineering Tools Detection (MASVS MASVS-RESILIENCE-4; 대체: MASTG-TEST-0354)
