// @xraygun name: screen_lock_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: CRYPTO-13
// @xraygun tests: MASTG-TEST-0249
// @xraygun autorun: true
// @xraygun priority: 50
// @xraygun bridges: java
// @xraygun params: {"backtrace_frames": 6}
// @xraygun description: KeyguardManager.isDeviceSecure/isKeyguardSecure/isKeyguardLocked 와 BiometricManager.canAuthenticate(androidx·플랫폼) 호출·반환값 관측 (기기 보안 잠금 검사 존재 여부)
// @xraygun version: 1
//
// MASTG-TEST-0249 (runtime use of secure screen lock detection APIs). The authenticator mask and the result code are decoded to their
// constant names; androidx.biometric delegates to the platform BiometricManager, so the platform event is suppressed right after an
// androidx event on the same thread. Presence-based evidence only.
(function () {
  const P = xr.params || {};
  const BT = Number(P.backtrace_frames || 6);
  const RESULTS = { "0": "BIOMETRIC_SUCCESS", "1": "BIOMETRIC_ERROR_HW_UNAVAILABLE", "11": "BIOMETRIC_ERROR_NONE_ENROLLED", "12": "BIOMETRIC_ERROR_NO_HARDWARE",
    "15": "BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED", "-1": "BIOMETRIC_STATUS_UNKNOWN", "-2": "BIOMETRIC_ERROR_UNSUPPORTED" };
  const androidxAt = {};   // tid → Date.now() of the last androidx canAuthenticate
  let hooked = 0, failed = 0;

  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  function maskName(mask) {
    if (mask === undefined || mask === null) return "default";
    const m = Number(mask), parts = [];
    if ((m & 255) === 255) parts.push("BIOMETRIC_WEAK");
    else if ((m & 15) === 15) parts.push("BIOMETRIC_STRONG");
    if (m & 32768) parts.push("DEVICE_CREDENTIAL");
    return (parts.length ? parts.join("|") : "0x" + m.toString(16)) + " (" + m + ")";
  }
  function resultName(ret) {
    const key = String(ret);
    return (RESULTS[key] || "code") + " (" + key + ")";
  }
  function authenticators(args) { return args.length ? args[args.length - 1] : null; }      // 플랫폼 내부 오버로드는 (userId, authenticators)
  function biometricOnly(mask) { return mask === null || (Number(mask) & 32768) === 0; }       // DEVICE_CREDENTIAL 이 없으면 생체 등록 여부만 묻는다
  function check(api, args, ret, general) {
    // general: 잠금이 '설정되어 있는지' 가 아니라 화면이 지금 잠겨 있는지·생체 인증을 쓸 수 있는지를 묻는 호출 → 잠금 검사의 근거로 세지 않는다
    // (undetermined). androidx.biometric 이 생체 인증 가능 여부를 정하려고 안에서 부르는 잠금 조회도 앱의 검사가 아니다
    const stack = xr.bt(undefined, BT);
    if (/KeyguardManager/.test(api) && stack.some(function (f) { return /^at\s+androidx\.biometric\./.test(String(f)); })) general = true;
    const tags = ["screen-lock-check"];
    if (general || xr.generalCaller(stack)) tags.push("undetermined");
    xr.evidence(api, args, { ret: ret, tags: tags, test: "MASTG-TEST-0249", items: ["CRYPTO-13"], backtrace: stack });
  }

  Java.perform(function () {
    const KeyguardManager = xr.javaUse("android.app.KeyguardManager");
    if (!KeyguardManager) { xr.progress("unsupported", { detail: "android.app.KeyguardManager 클래스 미발견" }); return; }
    ["isDeviceSecure", "isKeyguardSecure", "isKeyguardLocked", "isDeviceLocked", "inKeyguardRestrictedInputMode"].forEach(function (m) {
      if (typeof KeyguardManager[m] === "undefined") return;
      javaHook(KeyguardManager, m, function (args, ret) { check("android.app.KeyguardManager." + m, args.map(xr.str), String(ret), !/Secure$/.test(m)); });
    });
    const AxBiometricManager = xr.javaUse("androidx.biometric.BiometricManager");
    if (AxBiometricManager) {
      javaHook(AxBiometricManager, "canAuthenticate", function (args, ret) {
        androidxAt[Process.getCurrentThreadId()] = Date.now();
        check("androidx.biometric.BiometricManager.canAuthenticate", [maskName(authenticators(args))], resultName(ret), biometricOnly(authenticators(args)));
      });
    } else {
      xr.log("info", "androidx.biometric.BiometricManager 미발견 → 플랫폼 BiometricManager 만 관측");
    }
    const BiometricManager = xr.javaUse("android.hardware.biometrics.BiometricManager");
    if (BiometricManager) {
      javaHook(BiometricManager, "canAuthenticate", function (args, ret) {
        const t = androidxAt[Process.getCurrentThreadId()];
        if (t !== undefined && Date.now() - t < 50) return;
        check("android.hardware.biometrics.BiometricManager.canAuthenticate", [maskName(authenticators(args))], resultName(ret), biometricOnly(authenticators(args)));
      });
    }
    const FingerprintManager = xr.javaUse("android.hardware.fingerprint.FingerprintManager");
    if (FingerprintManager) {
      ["isHardwareDetected", "hasEnrolledFingerprints"].forEach(function (m) {
        javaHook(FingerprintManager, m, function (args, ret) { check("android.hardware.fingerprint.FingerprintManager." + m, [], String(ret), true); });      // 지문 등록 여부
      });
    }
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
