# MASVS-STORAGE 표준 요약 (MASWE v1.0.0 / MASTG v2.0.0)

자동 생성 문서. 출처: OWASP/maswe, OWASP/mastg 저장소 프론트매터 (CC BY-SA 4.0).

## MASVS v2.1.0 컨트롤

- MASVS-STORAGE-1: 민감 데이터를 안전하게 저장한다.
- MASVS-STORAGE-2: 민감 데이터 유출을 방지한다.

## MASWE 약점 (6개)

### MASWE-0001 - Sensitive Data Stored Unencrypted in Private Storage

- 플랫폼: android, ios / 프로파일: L2, EUDIW
- MASVS: MASVS-STORAGE-1, MASVS-STORAGE-2, MASVS-CRYPTO-2 / CWE: 200, 284, 312, 313, 732, 922
- 요구사항: The app encrypts sensitive data stored in private storage.
- 개요: This weakness occurs when an app stores sensitive data unencrypted in private storage locations, such as the application sandbox, where it can be exposed via incorrect file permissions, an app or device vulnerability, or data backup mechanisms.

- MASTG v2 테스트:
  - MASTG-TEST-0207 [android; dynamic, filesystem] Runtime Storage of Unencrypted Data in the App Sandbox
  - MASTG-TEST-0287 [android; dynamic, hooks, manual] Runtime Storage of Unencrypted Data via the SharedPreferences API
  - MASTG-TEST-0299 [ios; dynamic, filesystem] Data Protection Classes for Files in Private Storage
  - MASTG-TEST-0300 [ios; static, code] References to APIs for Storing Unencrypted Data in Private Storage
  - MASTG-TEST-0301 [ios; dynamic, hooks] Runtime Use of APIs for Storing Unencrypted Data in Private Storage
  - MASTG-TEST-0302 [ios; dynamic, filesystem] Sensitive Data Unencrypted in Private Storage Files
  - MASTG-TEST-0304 [android; static, code] References to Sensitive Data Unencrypted via Android Room Database
  - MASTG-TEST-0305 [android; static, dynamic] Sensitive Data Stored Unencrypted via DataStore
  - MASTG-TEST-0306 [android; static, code] References to Sensitive Data Stored Unencrypted via Android Room DB
  - MASTG-TEST-0320 [android; dynamic, hooks] WebViews Not Cleaning Up Sensitive Data
  - MASTG-TEST-0388 [ios; static, code, manual] References to Sensitive Data Stored Unprotected in Shared App Group Containers

### MASWE-0002 - Sensitive Data Stored Unencrypted Outside of Private Storage

- 플랫폼: android, ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-STORAGE-1, MASVS-STORAGE-2 / CWE: 200, 284, 312, 313, 732, 921, 922
- 요구사항: The app encrypts sensitive data stored outside of private storage.
- 개요: This weakness occurs when an app stores sensitive data unencrypted in shared or external storage, where other apps can access it without any user interaction.

- MASTG v2 테스트:
  - MASTG-TEST-0200 [android; dynamic, filesystem, manual] Files Written to External Storage
  - MASTG-TEST-0201 [android; dynamic, hooks, manual] Runtime Use of APIs to Access External Storage
  - MASTG-TEST-0202 [android; static, code, manual] References to APIs and Permissions for Accessing External Storage
  - MASTG-TEST-0303 [ios; static, code] References to APIs for Storing Unencrypted Data in Shared Storage

### MASWE-0003 - Cryptographic Keys Stored Outside of Platform Keystore

- 플랫폼: android, ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-STORAGE-1, MASVS-CRYPTO-2 / CWE: 312, 318, 321
- 요구사항: The app stores cryptographic keys inside the platform-provided secure keystore.
- 개요: This weakness occurs when cryptographic keys are stored outside the platform-provided secure keystore, in locations such as unencrypted preferences, unprotected files, or the application code itself.

- MASTG v2 테스트:
  - MASTG-TEST-0212 [android; static, code] Use of Hardcoded Cryptographic Keys in Code
  - MASTG-TEST-0213 [ios; static, code, manual] Use of Hardcoded Cryptographic Keys in Code
  - MASTG-TEST-0214 [ios; static, code, manual] Hardcoded Cryptographic Keys in Files

### MASWE-0004 - Sensitive Data Hardcoded in the App Package

- 플랫폼: android, ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-STORAGE-1 / CWE: 312, 321, 540, 798
- 요구사항: The app does not hardcode sensitive data in the application package.
- 개요: This weakness occurs when sensitive data is embedded in the app package (APK/IPA) and shipped with the app, where anyone who downloads the package can recover it.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0005 - Insertion of Sensitive Data into Logs

- 플랫폼: android, ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-STORAGE-2 / CWE: 209, 359, 497, 532
- 요구사항: The app excludes sensitive data from application logs.
- 개요: This weakness occurs when an app writes sensitive data to system or application logs. This may include sensitive user data, such as passwords, credit card numbers, or other personally identifiable information (PII), as well as sensitive system data, such as cryptographic keys or session tokens.

- MASTG v2 테스트:
  - MASTG-TEST-0203 [android; dynamic, hooks] Runtime Use of Logging APIs
  - MASTG-TEST-0231 [android; static, code] References to Logging APIs
  - MASTG-TEST-0296 [ios; dynamic, logs] Sensitive Data Exposure in Logs
  - MASTG-TEST-0297 [ios; static, code] Sensitive Data Exposure Through Logging APIs

### MASWE-0006 - Sensitive Data Not Excluded From Backup

- 플랫폼: android, ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-STORAGE-2 / CWE: 212, 313
- 요구사항: The app excludes sensitive data from backups.
- 개요: This weakness occurs when an app fails to exclude sensitive data from device backups, so that user and app secrets end up in cloud or local backup archives.

- MASTG v2 테스트:
  - MASTG-TEST-0215 [ios; static, code] Sensitive Data Not Marked For Backup Exclusion
  - MASTG-TEST-0216 [android; dynamic, filesystem] Sensitive Data Not Excluded From Backup
  - MASTG-TEST-0262 [android; static, code] References to Backup Configurations Not Excluding Sensitive Data
  - MASTG-TEST-0298 [ios; dynamic, hooks] Runtime Monitoring of Files Eligible for Backup

## 레거시 MASTG v1 테스트 (deprecated, 참고용)

- MASTG-TEST-0001 [android] Testing Local Storage for Sensitive Data (MASVS MASVS-STORAGE-1; 대체: MASTG-TEST-0207, MASTG-TEST-0200, MASTG-TEST-0201, MASTG-TEST-0202, MASTG-TEST-0304, MASTG-TEST-0305, MASTG-TEST-0306)
- MASTG-TEST-0012 [android] Testing the Device-Access-Security Policy (MASVS MASVS-STORAGE-1; 대체: MASTG-TEST-0247, MASTG-TEST-0249)
- MASTG-TEST-0052 [ios] Testing Local Data Storage (MASVS MASVS-STORAGE-1; 대체: MASTG-TEST-0299, MASTG-TEST-0300, MASTG-TEST-0301, MASTG-TEST-0302, MASTG-TEST-0303)
- MASTG-TEST-0003 [android] Testing Logs for Sensitive Data (MASVS MASVS-STORAGE-2; 대체: MASTG-TEST-0203, MASTG-TEST-0231)
- MASTG-TEST-0004 [android] Determining Whether Sensitive Data Is Shared with Third Parties via Embedded Services (MASVS MASVS-STORAGE-2; 대체: MASTG-TEST-0318, MASTG-TEST-0319)
- MASTG-TEST-0005 [android] Determining Whether Sensitive Data Is Shared with Third Parties via Notifications (MASVS MASVS-STORAGE-2; 대체: MASTG-TEST-0315)
- MASTG-TEST-0006 [android] Determining Whether the Keyboard Cache Is Disabled for Text Input Fields (MASVS MASVS-STORAGE-2; 대체: MASTG-TEST-0258)
- MASTG-TEST-0009 [android] Testing Backups for Sensitive Data (MASVS MASVS-STORAGE-2; 대체: MASTG-TEST-0216)
- MASTG-TEST-0011 [android] Testing Memory for Sensitive Data (MASVS MASVS-STORAGE-2; 대체: -)
- MASTG-TEST-0053 [ios] Checking Logs for Sensitive Data (MASVS MASVS-STORAGE-2; 대체: MASTG-TEST-0296, MASTG-TEST-0297)
- MASTG-TEST-0054 [ios] Determining Whether Sensitive Data Is Shared with Third Parties (MASVS MASVS-STORAGE-2; 대체: MASTG-TEST-0206, MASTG-TEST-0281)
- MASTG-TEST-0055 [ios] Finding Sensitive Data in the Keyboard Cache (MASVS MASVS-STORAGE-2; 대체: MASTG-TEST-0313, MASTG-TEST-0314)
- MASTG-TEST-0058 [ios] Testing Backups for Sensitive Data (MASVS MASVS-STORAGE-2; 대체: MASTG-TEST-0215, MASTG-TEST-0298)
- MASTG-TEST-0060 [ios] Testing Memory for Sensitive Data (MASVS MASVS-STORAGE-2; 대체: -)
