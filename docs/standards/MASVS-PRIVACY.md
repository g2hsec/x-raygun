# MASVS-PRIVACY 표준 요약 (MASWE v1.0.0 / MASTG v2.0.0)

자동 생성 문서. 출처: OWASP/maswe, OWASP/mastg 저장소 프론트매터 (CC BY-SA 4.0).

## MASVS v2.1.0 컨트롤

- MASVS-PRIVACY-1: 민감 데이터·리소스 접근을 최소화한다.
- MASVS-PRIVACY-2: 사용자 식별을 방지한다.
- MASVS-PRIVACY-3: 데이터 수집·사용에 대해 투명하게 공개한다.
- MASVS-PRIVACY-4: 사용자에게 데이터에 대한 통제권을 제공한다.

## MASWE 약점 (13개)

### MASWE-0066 - Inadequate Permission Management

- 플랫폼: android, ios / 프로파일: P, EUDIW
- MASVS: MASVS-PRIVACY-1 / CWE: 250
- 요구사항: The app adequately manages permissions.
- 개요: This weakness occurs when an app requests more permissions than it needs, keeps permissions it no longer needs, or fails to explain why permissions are required.

- MASTG v2 테스트:
  - MASTG-TEST-0254 [android; static, code] Dangerous App Permissions
  - MASTG-TEST-0255 [android; ] Permission Requests Not Minimized
  - MASTG-TEST-0256 [android; ] Missing Permission Rationale
  - MASTG-TEST-0257 [android; ] Not Resetting Unused Permissions
  - MASTG-TEST-0360 [ios; static, config, manual] Purpose String Accuracy for Reachable Protected Resource Access
  - MASTG-TEST-0361 [ios; dynamic, hooks, manual] Runtime Use of Protected Resource APIs Without Accurate Purpose Strings
  - MASTG-TEST-0362 [ios; static, package, manual] Entitlements for Unjustified Capability Exposure
  - MASTG-TEST-0363 [ios; dynamic, hooks, manual] Runtime Use of Entitlement-Backed APIs for Unjustified Capability Exposure
  - MASTG-TEST-0390 [ios; static, code, manual] Full Access Requested by a Custom Keyboard Extension

### MASWE-0067 - Lack of Anonymization or Pseudonymisation Measures

- 플랫폼: android, ios / 프로파일: P, EUDIW
- MASVS: MASVS-PRIVACY-2 / CWE: 359
- 요구사항: The app uses anonymization or pseudonymisation measures.
- 개요: This weakness occurs when an app processes or shares user data without applying anonymization, or pseudonymization measures allowing individuals to be identified and potentially tracked across different services and over time.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0068 - Incorrect Use of Identifiers for User Tracking

- 플랫폼: android, ios / 프로파일: P, EUDIW
- MASVS: MASVS-PRIVACY-2 / CWE: 359
- 요구사항: The app does not use persistent or unique identifiers in a way that enables user tracking.
- 개요: This weakness occurs when an app uses persistent or unique identifiers in a way that enables users to be recognized and followed over time and across different apps, devices, and services, often without their knowledge or consent.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0069 - Usage of Non-Privacy-Preserving Functionality

- 플랫폼: android, ios / 프로파일: P, EUDIW
- MASVS: MASVS-PRIVACY-2 / CWE: 359
- 요구사항: The app uses privacy-preserving functionality.
- 개요: This weakness occurs when an app uses functionality that unnecessarily exposes user data even though the platform provides a privacy-preserving alternative.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0070 - Inadequate Awareness for Privacy Relevant Actions

- 플랫폼: android, ios / 프로파일: P, EUDIW
- MASVS: MASVS-PRIVACY-2 / CWE: 359
- 요구사항: The app informs the user about the privacy implications before performing an action.
- 개요: This weakness occurs when an app performs a privacy relevant action without making its scope or material consequences reasonably apparent to the user.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0071 - Inadequate Defaults for Privacy Relevant Actions

- 플랫폼: android, ios / 프로파일: P, EUDIW
- MASVS: MASVS-PRIVACY-2 / CWE: 359
- 요구사항: The app uses adequate defaults for privacy relevant actions.
- 개요: This weakness occurs when an app uses defaults for a privacy relevant action that expose more data than is necessary for the expected functionality.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0072 - Inadequate Privacy Policy

- 플랫폼: android, ios / 프로파일: P, EUDIW
- MASVS: MASVS-PRIVACY-3 / CWE: 359
- 요구사항: The app provides an adequate privacy policy.
- 개요: This weakness occurs when an app does not provide users with a clear, accessible, and accurate statement of how their data is collected, processed, shared, and protected.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0073 - Inadequate Data Collection Declarations

- 플랫폼: android, ios / 프로파일: P, EUDIW
- MASVS: MASVS-PRIVACY-3, MASVS-PRIVACY-1 / CWE: 359
- 요구사항: The app adequately declares all user collected data.
- 개요: This weakness occurs when an app's stated data collection practices, such as those documented in Apple's [App Privacy Report](https://support.apple.com/en-us/102188) and [Privacy Nutrition Labels](https://support.apple.com/kb/HT211970), or Google's [Data Safety section](https://support.google.com/googleplay/android-developer/answer/10787469?hl=en), are incomplete or inconsistent with the app's actual behavior.

- MASTG v2 테스트:
  - MASTG-TEST-0206 [android; dynamic, network] Undeclared PII in Network Traffic Capture
  - MASTG-TEST-0318 [android; static, code] References to SDK APIs Known to Handle Sensitive User Data
  - MASTG-TEST-0319 [android; dynamic, hooks] Runtime Use of SDK APIs Known to Handle Sensitive User Data

### MASWE-0074 - Inadequate Tracking Domains Declarations

- 플랫폼: android, ios / 프로파일: P, EUDIW
- MASVS: MASVS-PRIVACY-3 / CWE: 359
- 요구사항: The app adequately declares all tracking domains it connects to.
- 개요: This weakness occurs when an app fails to declare the domains it uses for tracking, declares them incompletely, or declares them inconsistently with its actual network behavior.

- MASTG v2 테스트:
  - MASTG-TEST-0281 [ios; static, dynamic] Undeclared Known Tracking Domains

### MASWE-0075 - Non-Reproducible Builds

- 플랫폼: android, ios / 프로파일: P
- MASVS: MASVS-PRIVACY-3 / CWE: 1357, 494
- 요구사항: The app offers reproducible builds.
- 개요: This weakness occurs when compiling the app's source with the same build environment does not yield a bit-for-bit identical binary, making it impossible to independently verify that a distributed binary was built from the claimed, unmodified source.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0076 - Lack of Proper Data Management Controls

- 플랫폼: android, ios / 프로파일: P, EUDIW
- MASVS: MASVS-PRIVACY-4 / CWE: 359
- 요구사항: The app provides adequate controls to manage user data.
- 개요: This weakness occurs when an app does not provide users with mechanisms specifically designed to manage their personal data, leaving them without adequate options to exercise their rights over their own information.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0077 - Inadequate Data Visibility Controls

- 플랫폼: android, ios / 프로파일: P, EUDIW
- MASVS: MASVS-PRIVACY-4 / CWE: 359
- 요구사항: The app provides adequate controls over the visibility of user data.
- 개요: This weakness occurs when an app does not give users sufficient control over how their personal information is shared with other users or the broader environment.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0078 - Inadequate or Ambiguous User Consent Mechanisms

- 플랫폼: android, ios / 프로파일: P, EUDIW
- MASVS: MASVS-PRIVACY-4 / CWE: 200, 285, 358, 359
- 요구사항: The app requests user consent prior to any data processing.
- 개요: This weakness occurs when an app processes personal data without obtaining consent that is explicit, informed, and given prior to the processing, or when the consent request is vague, bundled, or coercive.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

## 레거시 MASTG v1 테스트 (deprecated, 참고용)

