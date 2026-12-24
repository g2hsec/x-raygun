# MASVS-CRYPTO 표준 요약 (MASWE v1.0.0 / MASTG v2.0.0)

자동 생성 문서. 출처: OWASP/maswe, OWASP/mastg 저장소 프론트매터 (CC BY-SA 4.0).

## MASVS v2.1.0 컨트롤

- MASVS-CRYPTO-1: 현재 강력한 암호를 업계 모범 사례에 따라 사용한다.
- MASVS-CRYPTO-2: 키 관리를 업계 모범 사례에 따라 수행한다.

## MASWE 약점 (11개)

### MASWE-0007 - Improper Encryption

- 플랫폼: android, ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-CRYPTO-1, MASVS-CRYPTO-2 / CWE: 208, 323, 325, 326, 327, 329, 780
- 요구사항: The app properly encrypts sensitive data.
- 개요: This weakness occurs when encryption is implemented with broken algorithms, insecure modes or parameters, or non-cryptographic techniques, leaving the protected data recoverable or forgeable without the key.

- MASTG v2 테스트:
  - MASTG-TEST-0210 [ios; static, code, manual] Broken Symmetric Encryption Algorithms
  - MASTG-TEST-0221 [android; static, code, manual] Broken Symmetric Encryption Algorithms
  - MASTG-TEST-0232 [android; static, code, manual] Broken Symmetric Encryption Modes
  - MASTG-TEST-0307 [android; static, code] References to Asymmetric Key Pairs Used For Multiple Purposes
  - MASTG-TEST-0308 [android; dynamic, hooks] Runtime Use of Asymmetric Key Pairs Used For Multiple Purposes
  - MASTG-TEST-0309 [android; static, code] References to Reused Initialization Vectors in Symmetric Encryption
  - MASTG-TEST-0310 [android; dynamic, hooks] Runtime Use of Reused Initialization Vectors in Symmetric Encryption
  - MASTG-TEST-0312 [android; static, code] References to Explicit Security Provider in Cryptographic APIs
  - MASTG-TEST-0317 [ios; static, code, manual] Broken Symmetric Encryption Modes
  - MASTG-TEST-0350 [android; dynamic, hooks, manual] Runtime Use of Broken Symmetric Encryption Modes

### MASWE-0008 - Improper Hashing

- 플랫폼: android, ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-CRYPTO-1 / CWE: 328
- 요구사항: The app properly hashes sensitive data.
- 개요: This weakness occurs when a broken or unsuitable hash function is used in a security-sensitive context, such as integrity checks, digital signatures, or certificate fingerprints.

- MASTG v2 테스트:
  - MASTG-TEST-0211 [ios; static, code, manual] Broken Hashing Algorithms

### MASWE-0009 - Improper Use of Message Authentication Code (MAC)

- 플랫폼: android, ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-CRYPTO-1, MASVS-CRYPTO-2 / CWE: 208, 323, 327, 354, 807
- 요구사항: The app properly uses Message Authentication Codes (MACs).
- 개요: This weakness occurs when a Message Authentication Code (MAC) is missing, built on broken primitives, or used incorrectly in a security-sensitive context, so the integrity and authenticity of messages are no longer guaranteed.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0010 - Improper Generation of Cryptographic Signatures

- 플랫폼: android, ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-CRYPTO-1, MASVS-CRYPTO-2 / CWE: 323, 326, 327, 330
- 요구사항: The app properly generates cryptographic signatures.
- 개요: This weakness occurs when cryptographic signatures are generated with weak algorithms, insufficient parameters, or flawed randomness, undermining the integrity and authenticity guarantees they are meant to provide.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0011 - Improper Verification of Cryptographic Signature

- 플랫폼: android, ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-CRYPTO-1 / CWE: 295, 347
- 요구사항: The app properly verifies cryptographic signatures.
- 개요: This weakness occurs when an app fails to verify cryptographic signatures correctly, accepting forged or tampered data as authentic.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0012 - Improper Random Number Generation

- 플랫폼: android, ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-CRYPTO-1 / CWE: 332, 337, 338
- 요구사항: The app properly generates random numbers.
- 개요: This weakness occurs when random values used in a security context are produced by a non-cryptographic pseudorandom number generator (PRNG) or derived from predictable seeds.

- MASTG v2 테스트:
  - MASTG-TEST-0204 [android; static, code, manual] Insecure Random API Usage
  - MASTG-TEST-0205 [android; static, code, manual] Non-random Sources Usage
  - MASTG-TEST-0311 [ios; static, code, manual] Insecure Random API Usage
  - MASTG-TEST-0349 [ios; dynamic, hooks, manual] Runtime Use of Insecure Random APIs

### MASWE-0013 - Improper Cryptographic Key Generation

- 플랫폼: android, ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-CRYPTO-2 / CWE: 331, 326, 337, 338, 522
- 요구사항: The app securely generates cryptographic keys.
- 개요: This weakness occurs when cryptographic keys are generated with insufficient length, insufficient entropy, or otherwise flawed generation processes, weakening every protection built on top of them.

- MASTG v2 테스트:
  - MASTG-TEST-0208 [android; static, code] Insufficient Key Sizes
  - MASTG-TEST-0209 [ios; static, code] Insufficient Key Sizes

### MASWE-0014 - Improper Cryptographic Key Derivation

- 플랫폼: android, ios / 프로파일: L1, L2, EUDIW
- MASVS: MASVS-CRYPTO-2 / CWE: 326, 327, 759, 760, 916
- 요구사항: The app derives cryptographic keys using approved key derivation functions.
- 개요: This weakness occurs when cryptographic keys are derived from passwords, passphrases, or other low-entropy inputs using a key derivation function (KDF) that is missing, unsuitable, or misconfigured.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0015 - Cryptographic Key Rotation Not Implemented

- 플랫폼: android, ios / 프로파일: L2, EUDIW
- MASVS: MASVS-CRYPTO-2 / CWE: 324
- 요구사항: The app rotates cryptographic keys regularly.
- 개요: This weakness occurs when an app uses cryptographic keys beyond their intended cryptoperiod without rotating them, so that a single key protects an ever-growing amount of data over an unbounded lifetime.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0016 - Cryptographic Key Access Not Restricted

- 플랫폼: android, ios / 프로파일: L2, EUDIW
- MASVS: MASVS-CRYPTO-2, MASVS-AUTH-2, MASVS-AUTH-3 / CWE: 284, 306
- 요구사항: The app restricts access to cryptographic keys.
- 개요: This weakness occurs when cryptographic keys can be used without restrictions on who may use them, under which device conditions, and for how long.

- MASTG v2 테스트: 없음 (MASWE 설명 기반 수동 점검)

### MASWE-0017 - Device Secure Lock Not Enforced

- 플랫폼: android, ios / 프로파일: L2, EUDIW
- MASVS: MASVS-CRYPTO-2 / CWE: 
- 요구사항: The app verifies that the device has a secure lock configured.
- 개요: This weakness occurs when an app enables sensitive functionality without verifying that the device has a secure lock screen (passcode, PIN, pattern, or biometric) configured. Without a secure lock screen, cryptographic material cannot be protected with the highest level of security, and sensitive data may be exposed to anyone with physical access to the device.

- MASTG v2 테스트:
  - MASTG-TEST-0246 [ios; dynamic, hooks] Runtime Use of Secure Screen Lock Detection APIs
  - MASTG-TEST-0247 [android; static, code] References to APIs for Detecting Secure Screen Lock
  - MASTG-TEST-0248 [ios; static, code] References to APIs for Detecting Secure Screen Lock
  - MASTG-TEST-0249 [android; dynamic, hooks] Runtime Use of Secure Screen Lock Detection APIs

## 레거시 MASTG v1 테스트 (deprecated, 참고용)

- MASTG-TEST-0013 [android] Testing Symmetric Cryptography (MASVS MASVS-CRYPTO-1; 대체: MASTG-TEST-0212, MASTG-TEST-0221, MASTG-TEST-0309, MASTG-TEST-0310)
- MASTG-TEST-0014 [android] Testing the Configuration of Cryptographic Standard Algorithms (MASVS MASVS-CRYPTO-1; 대체: MASTG-TEST-0312)
- MASTG-TEST-0016 [android] Testing Random Number Generation (MASVS MASVS-CRYPTO-1; 대체: MASTG-TEST-0204, MASTG-TEST-0205)
- MASTG-TEST-0061 [ios] Verifying the Configuration of Cryptographic Standard Algorithms (MASVS MASVS-CRYPTO-1; 대체: MASTG-TEST-0209, MASTG-TEST-0210, MASTG-TEST-0211)
- MASTG-TEST-0063 [ios] Testing Random Number Generation (MASVS MASVS-CRYPTO-1; 대체: MASTG-TEST-0311)
- MASTG-TEST-0015 [android] Testing the Purposes of Keys (MASVS MASVS-CRYPTO-2; 대체: MASTG-TEST-0307, MASTG-TEST-0308)
- MASTG-TEST-0062 [ios] Testing Key Management (MASVS MASVS-CRYPTO-2; 대체: MASTG-TEST-0213, MASTG-TEST-0214)
