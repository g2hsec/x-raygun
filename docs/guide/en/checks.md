# Checks and standards

This chapter explains which standards the tool follows, what it judges automatically, what it leaves to you, and what the app and device alone cannot show. For the standard IDs and automatic checks of each item, see the [list of check items](../../CHECKLIST.md) (in Korean).

## Coverage of the standards

| Standard | Version | Coverage |
|---|---|---|
| OWASP MASVS | v2.1.0 | All 24 controls |
| OWASP MASWE | v1.0.0 | All 78 weaknesses |
| OWASP MASTG | v2.0.0 | 202 of its tests are referenced |
| OWASP Mobile Top 10 | 2024 | All of M1–M10 |

- MASVS defines security requirements (controls), MASWE lists the weaknesses that violate them, and MASTG describes how to test for them.
- There are 98 check items. Each one maps to one MASVS control and to at least one MASWE weakness and one Top 10 category.
- Every item has steps that a person can follow. Full coverage does not mean that everything is judged automatically.
- MASWE and MASTG follow the OWASP repositories as of December 2026.

## Automatic verdicts and manual checks

Items that the tool can judge appear in the results. The rest go to the `수동 점검표` (Manual checklist). An automatic item also stays at `확인필요` (Needs review) when the evidence is not enough.

Of the 33 automatic items, the tool can give `양호` (Pass) by itself only for the 18 below. All of them read the app's settings or measure something. The others search for weak code or plain text. They stay at `확인필요` even when nothing is found, and you decide between `양호` and `해당없음` (N/A).

- App settings: STORAGE-02, STORAGE-08, AUTH-01, NETWORK-01, NETWORK-02, NETWORK-05, NETWORK-06, PLATFORM-05, PLATFORM-06, CODE-02, CODE-03, CODE-06, RESILIENCE-15, RESILIENCE-17
- Real traffic: NETWORK-03, NETWORK-04. NETWORK-05 and NETWORK-06 use both settings and traffic
- Values measured in the app files: CODE-05 (known vulnerabilities in libraries), RESILIENCE-11 (share of obfuscated names)

| Group | Items | Automatic | Manual checklist | What is judged automatically |
|---|---|---|---|---|
| STORAGE | 9 | 7 | 2 | Values stored in plain text on the device, logs, keys embedded in the app, backup settings, Keychain and file protection settings on iOS |
| CRYPTO | 13 | 1 | 12 | Use of weak ciphers such as DES, RC4, and ECB |
| AUTH | 9 | 1 | 8 | Components (screens, services, and so on) open to other apps without permission protection |
| NETWORK | 6 | 6 | 0 | Cleartext traffic, TLS versions, certificate validation, trust in user-installed CAs, pinning |
| PLATFORM | 16 | 7 | 9 | Exported components, clipboard, notifications, input fields, screen capture, WebView file access, FileProvider settings |
| CODE | 12 | 5 | 7 | SDK versions, libraries with known vulnerabilities, binary protections, SQL injection |
| RESILIENCE | 19 | 5 | 14 | Debug settings, WebView debugging, obfuscation, leftover debug information |
| PRIVACY | 14 | 1 | 13 | Declarations in the iOS Privacy Manifest |

Items go to the manual checklist for these reasons:

- **The server decides it**: session expiry, server-side authorization, verification of app attestation (Play Integrity, App Attest)
- **You need to know the business**: which transactions need extra authentication, which screens are sensitive
- **A name in the code is not enough**: whether the root detection code actually runs and stops the app, where an encryption key comes from
- **It depends on documents and policy**: the privacy policy, consent screens, data collection declared in the store

Automatic checks still run for manual items. What they find is counted as `단서 N건` (N leads), and the item moves to the results only when its verdict becomes `취약` (Vulnerable) or `오류` (Error). For the rules, see [Verdict rules](verdicts.md#manual-checklist).

## What you prepare and which checks run

A check that lacks its input does not run, and the item's note says why.

| What you prepare | What is checked | How to prepare it |
|---|---|---|
| Android manifest and decompiled code | App settings, components, dangerous calls in code, embedded keys, libraries | [Configuration file](configuration.md#prepare-android-app-files) |
| iOS IPA or `.app` folder | `Info.plist`, entitlements, binary protections, strings in the executable | [Preparing devices](devices.md#prepare-the-ipa) |
| A connected device | Logs, clipboard, screen capture. Stored files and databases only on a rooted or jailbroken device, or with a debug build of the app | [Preparing devices](devices.md) |
| Frida hooks | Functions the app actually called and the values it passed | [Hooks](hooks.md) |
| Proxy traffic | Cleartext traffic, TLS versions, certificate validation and pinning, values sent | [Traffic and proxies](traffic.md) |
| API server addresses (`target.api_hosts`) | TLS versions and certificates of the servers | [Configuration file](configuration.md) |

To find known vulnerabilities, the tool sends library names and versions to OSV, a public vulnerability database. Without an internet connection, the item stays at `확인필요`. To turn it off, see [Security and limits](security.md).

## OWASP Mobile Top 10

What the app and device alone cannot show needs a separate server assessment or answers from the people in charge.

| No. | Name | What this tool looks at | Check separately |
|---|---|---|---|
| M1 | Improper Credential Usage | Keys and passwords left in the app and on the device, values sent over the network | Key rotation and revocation on the server |
| M2 | Inadequate Supply Chain Security | Libraries and SDKs in the app, known vulnerabilities | Build and release process, signing key management |
| M3 | Insecure Authentication/Authorization | Components open to other apps, how biometrics are used | Authorization on the server |
| M4 | Insufficient Input/Output Validation | SQL injection, input handling in deep links and WebViews | Input validation on the server |
| M5 | Insecure Communication | Cleartext traffic, TLS, certificate validation, pinning | Traffic between servers |
| M6 | Inadequate Privacy Controls | Permissions, use of identifiers, values sent out | Privacy policy, retention and disposal |
| M7 | Insufficient Binary Protections | Obfuscation, debug information, code and runtime records of protections such as root detection | Monitoring for repackaged apps |
| M8 | Security Misconfiguration | Settings in the manifest and `Info.plist`, WebView settings | Cloud and backend settings |
| M9 | Insecure Data Storage | Stored files, databases, logs, backups, Keychain | Data stored on the server |
| M10 | Insufficient Cryptography | Weak algorithms and how keys are used | Key management on the server |

## Browse the items

```bash
xraygun items                    # all items
xraygun items --group NETWORK    # one group only
xraygun items --platform ios     # only items that apply to iOS
xraygun manual                   # manual checklist and how to check each item
xraygun vuln STORAGE-01          # explanation, evidence, and fix for one item
```

For `manual` and `vuln`, keep `xraygun serve` running and use another terminal.

- Severity is `상` (High), `중` (Medium), or `하` (Low), a fixed default for each item. The real risk differs from app to app, so reassess it before you hand over a report.
- Android-only items become `해당없음` (N/A) for an iOS app, and iOS-only items for an Android app.
- For the names and parameters of the automatic checks, see [SPEC.md section 5](../../SPEC.md#5-플러그인-api-와-로스터) (in Korean). To add your own, see [Adding items and plugins](extending.md).

The item descriptions and steps contain material translated and adapted from OWASP MASVS, MASWE, and MASTG under CC BY-SA 4.0. See [NOTICE](../../../NOTICE) for attribution.
