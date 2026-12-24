# MASVS-PLATFORM 표준 요약 (MASWE v1.0.0 / MASTG v2.0.0)

자동 생성 문서. 출처: OWASP/maswe, OWASP/mastg 저장소 프론트매터 (CC BY-SA 4.0).

## MASVS v2.1.0 컨트롤

- MASVS-PLATFORM-1: IPC 메커니즘을 안전하게 사용한다.
- MASVS-PLATFORM-2: WebView 를 안전하게 사용한다.
- MASVS-PLATFORM-3: 사용자 인터페이스를 안전하게 사용한다.

## MASWE 약점 (12개)

### MASWE-0029 - Insecure Deep Links

- 플랫폼: android, ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-PLATFORM-1, MASVS-STORAGE-2, MASVS-CODE-4 / CWE: 939, 917
- 요구사항: The app securely handles deep links.
- 개요: This weakness occurs when an app handles deep links insecurely, relying on unverified schemes or trusting the attacker-controllable data they carry.

- MASTG v2 테스트:
  - MASTG-TEST-0370 [ios; static, code] Missing Input Validation in Custom URL Scheme Handlers
  - MASTG-TEST-0371 [ios; static, code] Missing Source Validation in Custom URL Scheme Handlers
  - MASTG-TEST-0393 [android; static, config] Use of Unverified App Links
  - MASTG-TEST-0394 [android; static, code, manual] Missing Input Validation in Custom URL Scheme Handlers
  - MASTG-TEST-0395 [ios; static, code, manual] Missing Input Validation in Universal Link Handlers

### MASWE-0030 - Improper Use of the Clipboard

- 플랫폼: android, ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-PLATFORM-1, MASVS-STORAGE-2 / CWE: 200, 668
- 요구사항: The app uses the clipboard securely and only with user consent.
- 개요: This weakness occurs when an app places sensitive data on the system clipboard, or handles clipboard content insecurely, exposing that data beyond the app's control.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0031 - Allowing Untrusted App Extensions

- 플랫폼: ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-PLATFORM-1, MASVS-STORAGE-2 / CWE: 829
- 요구사항: The app only permits trusted app extensions to interact with it.
- 개요: This weakness occurs when an app allows untrusted app extensions, such as custom keyboards or share and action extensions, to interact with it and observe the data it handles.

- MASTG v2 테스트:
  - MASTG-TEST-0389 [ios; static, code, manual] References to the App-Wide Restriction of Custom Keyboards

### MASWE-0032 - Insecure Intents

- 플랫폼: android / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-PLATFORM-1, MASVS-STORAGE-2 / CWE: 927, 940
- 요구사항: The app securely handles intents.
- 개요: This weakness occurs when an app creates or handles Android intents insecurely, allowing other apps to intercept, redirect, or manipulate its communication.

- MASTG v2 테스트:
  - MASTG-TEST-0372 [android; static, code, manual] Implicit Intents Used for Internal App Communication
  - MASTG-TEST-0374 [android; static, code, manual] References to Implicit Intents Carrying Sensitive Extras
  - MASTG-TEST-0381 [android; static] References to Insecure PendingIntent Creation

### MASWE-0033 - Sensitive Native Functionality Exposed in WebViews

- 플랫폼: android, ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-PLATFORM-2, MASVS-STORAGE-2 / CWE: 749, 94
- 요구사항: The app does not expose sensitive native functionality to WebView content.
- 개요: This weakness occurs when an app exposes sensitive native functionality to content loaded in its WebViews, most commonly through JavaScript bridges.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0034 - WebViews Allow Access to Local Resources with Untrusted Content

- 플랫폼: android, ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-PLATFORM-2, MASVS-STORAGE-2, MASVS-CODE-4 / CWE: 22, 79, 200, 669
- 요구사항: The app only allows trusted WebView content to access local resources.
- 개요: This weakness occurs when a WebView is configured to access local resources while also rendering untrusted content, allowing that content to reach files and data outside the web sandbox.

- MASTG v2 테스트:
  - MASTG-TEST-0250 [android; static, code] References to Content Provider Access in WebViews
  - MASTG-TEST-0251 [android; dynamic, hooks, manual] Runtime Use of Content Provider Access APIs in WebViews
  - MASTG-TEST-0252 [android; static, code] References to Local File Access in WebViews
  - MASTG-TEST-0253 [android; dynamic, hooks, manual] Runtime Use of Local File Access APIs in WebViews
  - MASTG-TEST-0333 [ios; static, code, manual] Overly Broad File Read Access in WebViews
  - MASTG-TEST-0334 [android; static, code, manual] Native Code Exposed Through WebViews
  - MASTG-TEST-0335 [ios; static, code, manual] WebView File Origin Access Relaxed by Configuration
  - MASTG-TEST-0336 [ios; dynamic, hooks, manual] Runtime Setting of Relaxed WebView File Origin Policies
  - MASTG-TEST-0376 [ios; static, code] References to Native Bridge APIs in WebViews
  - MASTG-TEST-0377 [ios; static, code, manual] References to `evaluateJavaScript` Used as Bridge Reply in `WKScriptMessageHandler`
  - MASTG-TEST-0378 [ios; static, code, manual] References to Password Fields in WebView-Loaded HTML
  - MASTG-TEST-0379 [ios; static, code] References to `evaluateJavaScript` Without Content World Isolation
  - MASTG-TEST-0380 [ios; static, code, manual] References to `evaluateJavaScript` Writing Sensitive Data into WebView DOM

### MASWE-0035 - WebViews Loading Untrusted Content

- 플랫폼: android, ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-PLATFORM-2, MASVS-CODE-4 / CWE: 79, 601, 829
- 요구사항: The app only allows trusted content in WebViews.
- 개요: This weakness occurs when a WebView loads URLs, HTML, or JavaScript from untrusted sources, or lets users navigate to arbitrary sites outside the developer's control.

- MASTG v2 테스트:
  - MASTG-TEST-0331 [ios; static, code] Use of Deprecated WebView APIs
  - MASTG-TEST-0332 [ios; static, code, manual] Attacker-Controlled URI in WebViews
  - MASTG-TEST-0398 [android; static, code, manual] References to WebViewClient URL Loading Handlers
  - MASTG-TEST-0399 [android; static, config, code] SafeBrowsing Disabled
  - MASTG-TEST-0400 [android; dynamic, hooks, manual] Runtime Use of WebViewClient URL Loading Handlers

### MASWE-0036 - Unnecessary Exposure of Sensitive Data via the User Interface

- 플랫폼: android, ios / 프로파일: L2, EUDIW
- MASVS: MASVS-PLATFORM-3, MASVS-STORAGE-2 / CWE: 200, 359
- 요구사항: The app does not unnecessarily expose sensitive data through its user interface.
- 개요: This weakness occurs when an app exposes sensitive data beyond what is required for the user's current task, or exposes required data without protections proportionate to its sensitivity through its user interface.

- MASTG v2 테스트:
  - MASTG-TEST-0258 [android; static, code] References to Keyboard Caching Attributes in UI Elements
  - MASTG-TEST-0276 [ios; static, code, manual] Use of the iOS General Pasteboard
  - MASTG-TEST-0277 [ios; dynamic, hooks] Sensitive Data in the iOS General Pasteboard at Runtime
  - MASTG-TEST-0278 [ios; static, code] Pasteboard Contents Not Cleared After Use
  - MASTG-TEST-0279 [ios; static, code] Pasteboard Contents Not Expiring
  - MASTG-TEST-0280 [ios; static, code] Pasteboard Contents Not Restricted to Local Device
  - MASTG-TEST-0313 [ios; static, code, manual] References to APIs for Preventing Keyboard Caching of Text Fields
  - MASTG-TEST-0314 [ios; dynamic, hooks] Runtime Monitoring of Text Fields Eligible for Keyboard Caching
  - MASTG-TEST-0316 [android; static, code, manual] App Exposing User Authentication Data in Text Input Fields
  - MASTG-TEST-0340 [android; static, code] References to Overlay Attack Protections
  - MASTG-TEST-0346 [ios; static, code, manual] References to APIs Hiding Sensitive Data in Text Input Fields
  - MASTG-TEST-0347 [ios; dynamic, hooks] Runtime Use of APIs Hiding Sensitive Data in Text Input Fields

### MASWE-0037 - Unnecessary Exposure of Sensitive Data via Notifications

- 플랫폼: android, ios / 프로파일: L2, EUDIW
- MASVS: MASVS-PLATFORM-3, MASVS-STORAGE-2 / CWE: 200, 359
- 요구사항: The app does not unnecessarily expose sensitive data through system notifications.
- 개요: This weakness occurs when an app includes more sensitive data (such as one-time codes, message contents, or account details) than necessary in a system notification.

- MASTG v2 테스트:
  - MASTG-TEST-0315 [android; static, code] Sensitive Data Exposed via Notifications

### MASWE-0038 - Insufficient Protection of Sensitive Data from Screenshots or Screen Recordings

- 플랫폼: android, ios / 프로파일: L2, EUDIW
- MASVS: MASVS-PLATFORM-3, MASVS-STORAGE-2 / CWE: 200, 359
- 요구사항: The app removes or masks sensitive data from its views when moved to the background, when being recorded or when a screenshot is taken.
- 개요: This weakness occurs when sensitive data displayed by an app can be captured in screenshots or screen recordings, and the app does not prevent the capture or conceal or redact the data when such protection is warranted.

- MASTG v2 테스트:
  - MASTG-TEST-0289 [android; dynamic, filesystem, manual] Runtime Verification of Sensitive Content Exposure in Screenshots During App Backgrounding
  - MASTG-TEST-0290 [ios; dynamic, filesystem] Runtime Verification of Sensitive Content Exposure in Screenshots During App Backgrounding
  - MASTG-TEST-0291 [android; static, code] References to Screen Capturing Prevention APIs
  - MASTG-TEST-0292 [android; static, code] `setRecentsScreenshotEnabled` Not Used to Prevent Screenshots When Backgrounded
  - MASTG-TEST-0293 [android; static, code] `setSecure` Not Used to Prevent Screenshots in SurfaceViews
  - MASTG-TEST-0294 [android; static, code] `SecureOn` Not Used to Prevent Screenshots in Compose Dialogs

### MASWE-0039 - App Vulnerable to Overlay Attacks

- 플랫폼: android, ios / 프로파일: L2, EUDIW
- MASVS: MASVS-PLATFORM-3, MASVS-CODE-1 / CWE: 1021
- 요구사항: The app protects its sensitive screens against overlay attacks.
- 개요: This weakness occurs when an app does not defend its sensitive screens against being fully or partially obscured by attacker-controlled windows.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0040 - Sensitive Data Leaked via Accessibility Services

- 플랫폼: android, ios / 프로파일: L2, EUDIW
- MASVS: MASVS-PLATFORM-3, MASVS-STORAGE-2 / CWE: 200, 359
- 요구사항: The app prevents sensitive data from being exposed to, or captured by, accessibility services.
- 개요: This weakness occurs when an app exposes sensitive data to accessibility APIs beyond what is necessary, making it harvestable by malicious or overly privileged accessibility services.

- MASTG v2 테스트:
  - MASTG-TEST-0316 [android; static, code, manual] App Exposing User Authentication Data in Text Input Fields
  - MASTG-TEST-0403 [android; static, code, manual] References to Accessibility Data Sensitivity APIs
  - MASTG-TEST-0404 [android; dynamic, hooks, manual] Runtime Verification of Accessibility Data Sensitivity

## 레거시 MASTG v1 테스트 (deprecated, 참고용)

- MASTG-TEST-0007 [android] Determining Whether Sensitive Stored Data Has Been Exposed via IPC Mechanisms (MASVS MASVS-PLATFORM-1; 대체: MASTG-TEST-0339, MASTG-TEST-0355, MASTG-TEST-0356, MASTG-TEST-0357)
- MASTG-TEST-0024 [android] Testing for App Permissions (MASVS MASVS-PLATFORM-1; 대체: MASTG-TEST-0254)
- MASTG-TEST-0028 [android] Testing Deep Links (MASVS MASVS-PLATFORM-1; 대체: MASTG-TEST-0393, MASTG-TEST-0394)
- MASTG-TEST-0029 [android] Testing for Sensitive Functionality Exposure Through IPC (MASVS MASVS-PLATFORM-1; 대체: MASTG-TEST-0364, MASTG-TEST-0365, MASTG-TEST-0366)
- MASTG-TEST-0030 [android] Testing for Vulnerable Implementation of PendingIntent (MASVS MASVS-PLATFORM-1; 대체: MASTG-TEST-0381)
- MASTG-TEST-0056 [ios] Determining Whether Sensitive Data Is Exposed via IPC Mechanisms (MASVS MASVS-PLATFORM-1; 대체: -)
- MASTG-TEST-0069 [ios] Testing App Permissions (MASVS MASVS-PLATFORM-1; 대체: MASTG-TEST-0360, MASTG-TEST-0361, MASTG-TEST-0362, MASTG-TEST-0363)
- MASTG-TEST-0070 [ios] Testing Universal Links (MASVS MASVS-PLATFORM-1; 대체: MASTG-TEST-0370, MASTG-TEST-0371, MASTG-TEST-0395)
- MASTG-TEST-0071 [ios] Testing UIActivity Sharing (MASVS MASVS-PLATFORM-1; 대체: -)
- MASTG-TEST-0072 [ios] Testing App Extensions (MASVS MASVS-PLATFORM-1; 대체: MASTG-TEST-0388, MASTG-TEST-0389, MASTG-TEST-0299, MASTG-TEST-0346, MASTG-TEST-0347)
- MASTG-TEST-0073 [ios] Testing UIPasteboard (MASVS MASVS-PLATFORM-1; 대체: MASTG-TEST-0276, MASTG-TEST-0277, MASTG-TEST-0278, MASTG-TEST-0279, MASTG-TEST-0280)
- MASTG-TEST-0075 [ios] Testing Custom URL Schemes (MASVS MASVS-PLATFORM-1; 대체: MASTG-TEST-0370, MASTG-TEST-0371)
- MASTG-TEST-0031 [android] Testing JavaScript Execution in WebViews (MASVS MASVS-PLATFORM-2; 대체: -)
- MASTG-TEST-0032 [android] Testing WebView Protocol Handlers (MASVS MASVS-PLATFORM-2; 대체: MASTG-TEST-0250, MASTG-TEST-0251, MASTG-TEST-0252, MASTG-TEST-0253)
- MASTG-TEST-0033 [android] Testing for Java Objects Exposed Through WebViews (MASVS MASVS-PLATFORM-2; 대체: MASTG-TEST-0334)
- MASTG-TEST-0037 [android] Testing WebViews Cleanup (MASVS MASVS-PLATFORM-2; 대체: MASTG-TEST-0320)
- MASTG-TEST-0076 [ios] Testing iOS WebViews (MASVS MASVS-PLATFORM-2; 대체: MASTG-TEST-0331, MASTG-TEST-0332, MASTG-TEST-0333)
- MASTG-TEST-0077 [ios] Testing WebView Protocol Handlers (MASVS MASVS-PLATFORM-2; 대체: MASTG-TEST-0335, MASTG-TEST-0336)
- MASTG-TEST-0078 [ios] Determining Whether Native Methods Are Exposed Through WebViews (MASVS MASVS-PLATFORM-2; 대체: MASTG-TEST-0376, MASTG-TEST-0377, MASTG-TEST-0378, MASTG-TEST-0379, MASTG-TEST-0380)
- MASTG-TEST-0008 [android] Checking for Sensitive Data Disclosure Through the User Interface (MASVS MASVS-PLATFORM-3; 대체: MASTG-TEST-0316)
- MASTG-TEST-0010 [android] Finding Sensitive Information in Auto-Generated Screenshots (MASVS MASVS-PLATFORM-3; 대체: MASTG-TEST-0289, MASTG-TEST-0291)
- MASTG-TEST-0035 [android] Testing for Overlay Attacks (MASVS MASVS-PLATFORM-3; 대체: MASTG-TEST-0340)
- MASTG-TEST-0057 [ios] Checking for Sensitive Data Disclosed Through the User Interface (MASVS MASVS-PLATFORM-3; 대체: MASTG-TEST-0346, MASTG-TEST-0347)
- MASTG-TEST-0059 [ios] Testing Auto-Generated Screenshots for Sensitive Information (MASVS MASVS-PLATFORM-3; 대체: MASTG-TEST-0290)
