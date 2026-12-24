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
  function check(api, args, ret) {
    xr.evidence(api, args, { ret: ret, tags: ["screen-lock-check"], test: "MASTG-TEST-0249", items: ["CRYPTO-13"], backtrace: xr.bt(undefined, BT) });
  }

  Java.perform(function () {
    const KeyguardManager = xr.javaUse("android.app.KeyguardManager");
    if (!KeyguardManager) { xr.progress("unsupported", { detail: "android.app.KeyguardManager 클래스 미발견" }); return; }
    ["isDeviceSecure", "isKeyguardSecure", "isKeyguardLocked", "isDeviceLocked", "inKeyguardRestrictedInputMode"].forEach(function (m) {
      if (typeof KeyguardManager[m] === "undefined") return;
      javaHook(KeyguardManager, m, function (args, ret) { check("android.app.KeyguardManager." + m, args.map(xr.str), String(ret)); });
    });
    const AxBiometricManager = xr.javaUse("androidx.biometric.BiometricManager");
    if (AxBiometricManager) {
      javaHook(AxBiometricManager, "canAuthenticate", function (args, ret) {
        androidxAt[Process.getCurrentThreadId()] = Date.now();
        check("androidx.biometric.BiometricManager.canAuthenticate", [maskName(args.length ? args[0] : null)], resultName(ret));
      });
    } else {
      xr.log("info", "androidx.biometric.BiometricManager 미발견 → 플랫폼 BiometricManager 만 관측");
    }
    const BiometricManager = xr.javaUse("android.hardware.biometrics.BiometricManager");
    if (BiometricManager) {
      javaHook(BiometricManager, "canAuthenticate", function (args, ret) {
        const t = androidxAt[Process.getCurrentThreadId()];
        if (t !== undefined && Date.now() - t < 50) return;
        check("android.hardware.biometrics.BiometricManager.canAuthenticate", [maskName(args.length ? args[0] : null)], resultName(ret));
      });
    }
    const FingerprintManager = xr.javaUse("android.hardware.fingerprint.FingerprintManager");
    if (FingerprintManager) {
      ["isHardwareDetected", "hasEnrolledFingerprints"].forEach(function (m) {
        javaHook(FingerprintManager, m, function (args, ret) { check("android.hardware.fingerprint.FingerprintManager." + m, [], String(ret)); });
      });
    }
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
