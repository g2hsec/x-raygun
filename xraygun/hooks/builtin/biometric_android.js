// @xraygun name: biometric_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: AUTH-04, AUTH-05, AUTH-06, CRYPTO-12
// @xraygun tests: MASTG-TEST-0326, MASTG-TEST-0327, MASTG-TEST-0328, MASTG-TEST-0329, MASTG-TEST-0330
// @xraygun autorun: true
// @xraygun priority: 50
// @xraygun bridges: java
// @xraygun params: {"rescan_seconds": 10, "max_rescans": 30, "backtrace_frames": 6}
// @xraygun description: BiometricPrompt.authenticate(CryptoObject 결속 여부)·PromptInfo Builder(허용 인증 수단·확인 요구)·AuthenticationCallback 결과·KeyGenParameterSpec 인증 조건·FingerprintManager 호출 관측
// @xraygun version: 1
//
// Runtime mirror of the static biometric tests (MASTG-TEST-0326..0330, AUTH-04/05/06 and CRYPTO-12 rows). Events carry items hints:
// CryptoObject binding and confirmation to AUTH-04, device-credential fallback to AUTH-05, enrollment invalidation to AUTH-06, key
// authentication parameters to CRYPTO-12 (and to AUTH-05 when the device credential also unlocks the key). App-defined AuthenticationCallback subclasses are discovered among loaded classes and
// rescanned every rescan_seconds. Nothing is bypassed or altered.
(function () {
  const P = xr.params || {};
  const RESCAN = Number(P.rescan_seconds === undefined ? 10 : P.rescan_seconds);
  const MAX_RESCANS = Number(P.max_rescans || 30);
  const BT = Number(P.backtrace_frames || 6);
  const PLATFORM_RX = /^(java\.|javax\.|android\.|androidx\.|com\.android\.|kotlin\.|kotlinx\.|dalvik\.|libcore\.)/;
  const DEVICE_CREDENTIAL = 32768, AUTH_DEVICE_CREDENTIAL = 1, AUTH_BIOMETRIC_STRONG = 2;
  const CALLBACK_BASES = ["androidx.biometric.BiometricPrompt$AuthenticationCallback", "android.hardware.biometrics.BiometricPrompt$AuthenticationCallback",
    "android.hardware.fingerprint.FingerprintManager$AuthenticationCallback"];
  const hookedClasses = {};
  let hooked = 0, failed = 0, rescans = 0;

  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  function bio(api, args, extraTags, items, ret) {
    const tags = ["biometric"].concat(extraTags || []);
    xr.evidence(api, args, { ret: ret, tags: tags, items: items, backtrace: xr.bt(undefined, BT) });
  }
  function authenticatorsName(mask) {
    const m = Number(mask), parts = [];
    if ((m & 255) === 255) parts.push("BIOMETRIC_WEAK");
    else if ((m & 15) === 15) parts.push("BIOMETRIC_STRONG");
    if (m & DEVICE_CREDENTIAL) parts.push("DEVICE_CREDENTIAL");
    return (parts.length ? parts.join("|") : "0x" + m.toString(16)) + " (" + m + ")";
  }
  function authTypeName(type) {
    const t = Number(type), parts = [];
    if (t & AUTH_DEVICE_CREDENTIAL) parts.push("AUTH_DEVICE_CREDENTIAL");
    if (t & AUTH_BIOMETRIC_STRONG) parts.push("AUTH_BIOMETRIC_STRONG");
    return (parts.length ? parts.join("|") : "0x" + t.toString(16)) + " (" + t + ")";
  }
  function promptInfo(info) {
    // androidx PromptInfo getters (guarded: older library versions lack some of them)
    const out = { text: [], tags: [] };
    try { out.text.push("title=" + xr.str(info.getTitle())); } catch (e) { /* ignore */ }
    try {
      const auth = Number(info.getAllowedAuthenticators());
      out.text.push("authenticators=" + authenticatorsName(auth));
      if (auth & DEVICE_CREDENTIAL) out.tags.push("device-credential");
    } catch (e) { /* ignore */ }
    try {
      if (info.isDeviceCredentialAllowed() === true) {
        out.text.push("deviceCredentialAllowed=true");
        if (out.tags.indexOf("device-credential") < 0) out.tags.push("device-credential");
      }
    } catch (e) { /* ignore */ }
    try {
      if (info.isConfirmationRequired() === false) { out.text.push("confirmationRequired=false"); out.tags.push("no-confirmation"); }
    } catch (e) { /* ignore */ }
    return out;
  }
  function alias(builder) {
    try { return "alias=" + xr.str(builder.mKeystoreAlias.value); } catch (e) { return "alias=?"; }
  }
  function implementations(baseName, methodName) {
    const found = [];
    const base = xr.javaUse(baseName);
    if (!base) return found;
    const candidates = [];
    try {
      Java.enumerateMethods("*!" + methodName + "/u").forEach(function (group) {
        group.classes.forEach(function (c) { candidates.push(c.name); });
      });
    } catch (e) {
      Java.enumerateLoadedClasses({
        onMatch: function (name) { if (!PLATFORM_RX.test(name)) candidates.push(name); },
        onComplete: function () { }
      });
    }
    candidates.forEach(function (name) {
      if (hookedClasses[name] || PLATFORM_RX.test(name)) return;
      try {
        const k = Java.use(name);
        if (!k.class.isInterface() && base.class.isAssignableFrom(k.class)) found.push({ name: name, cls: k });
      } catch (e) { /* class not accessible from the app loader */ }
    });
    return found;
  }
  function hookCallback(entry) {
    hookedClasses[entry.name] = true;
    javaHook(entry.cls, "onAuthenticationSucceeded", function (args) {
      let crypto = false;
      try { crypto = args[0] != null && args[0].getCryptoObject() != null; } catch (e) { crypto = false; }
      bio(entry.name + ".onAuthenticationSucceeded", ["cryptoObject=" + crypto], [crypto ? "cryptoobject" : "no-cryptoobject"], ["AUTH-04"]);
    });
  }
  function scan() {
    CALLBACK_BASES.forEach(function (base) { implementations(base, "onAuthenticationSucceeded").forEach(hookCallback); });
  }
  function hookKeyBuilder(cls, prefix) {
    if (!cls) return;
    javaHook(cls, "setUserAuthenticationRequired", function (args, ret, self) {
      bio(prefix + ".setUserAuthenticationRequired", [alias(self), String(args[0])], [], args[0] === true ? ["AUTH-04", "CRYPTO-12"] : ["CRYPTO-12"]);
    });
    javaHook(cls, "setUserAuthenticationValidityDurationSeconds", function (args, ret, self) {
      const n = Number(args[0]);
      // Any value but -1 means setUserAuthenticationParameters(n, DEVICE_CREDENTIAL|BIOMETRIC_STRONG). -1 (biometric per use) is no AUTH-05
      // observation: the base tag alone would count as a pass there.
      const credential = n !== -1;
      bio(prefix + ".setUserAuthenticationValidityDurationSeconds", [alias(self), "seconds=" + n],
        (n > 0 ? ["validity-positive"] : []).concat(credential ? ["device-credential"] : []),
        credential ? ["AUTH-04", "AUTH-05", "CRYPTO-12"] : ["AUTH-04", "CRYPTO-12"]);
    });
    if (typeof cls.setUserAuthenticationParameters !== "undefined") {
      javaHook(cls, "setUserAuthenticationParameters", function (args, ret, self) {
        const timeout = Number(args[0]), type = Number(args[1]);
        const extra = [];
        if (timeout > 0) extra.push("validity-positive");
        if (type & AUTH_DEVICE_CREDENTIAL) extra.push("device-credential");
        bio(prefix + ".setUserAuthenticationParameters", [alias(self), "timeout=" + timeout, "type=" + authTypeName(type)], extra, ["AUTH-04", "AUTH-05", "CRYPTO-12"]);
      });
    }
    javaHook(cls, "setInvalidatedByBiometricEnrollment", function (args, ret, self) {
      bio(prefix + ".setInvalidatedByBiometricEnrollment", [alias(self), String(args[0])], args[0] === false ? ["invalidate-false"] : ["invalidate-true"], ["AUTH-06"]);
    });
  }

  Java.perform(function () {
    const AxPrompt = xr.javaUse("androidx.biometric.BiometricPrompt");
    const Prompt = xr.javaUse("android.hardware.biometrics.BiometricPrompt");
    if (!AxPrompt && !Prompt) xr.progress("unsupported", { detail: "BiometricPrompt 클래스 미발견 (androidx·플랫폼) → 생체 인증 미사용 추정, 키 인증 조건만 관측" });
    xr.log("info", "생체 인증 클래스: androidx=" + (AxPrompt ? "있음" : "없음") + ", platform=" + (Prompt ? "있음" : "없음"));

    if (AxPrompt) {
      javaHook(AxPrompt, "authenticate", function (args) {
        const info = promptInfo(args[0]);
        const crypto = args.length > 1 && args[1] != null;
        bio("androidx.biometric.BiometricPrompt.authenticate", info.text.concat(["cryptoObject=" + crypto]),
          [crypto ? "cryptoobject" : "no-cryptoobject"].concat(info.tags), ["AUTH-04", "AUTH-05"]);
      });
      const AxBuilder = xr.javaUse("androidx.biometric.BiometricPrompt$PromptInfo$Builder");
      if (AxBuilder) {
        const prefix = "androidx.biometric.BiometricPrompt$PromptInfo$Builder";
        if (typeof AxBuilder.setAllowedAuthenticators !== "undefined") {
          javaHook(AxBuilder, "setAllowedAuthenticators", function (args) {
            const m = Number(args[0]);
            bio(prefix + ".setAllowedAuthenticators", [authenticatorsName(m)], (m & DEVICE_CREDENTIAL) ? ["device-credential"] : [], ["AUTH-05"]);
          });
        }
        if (typeof AxBuilder.setDeviceCredentialAllowed !== "undefined") {
          javaHook(AxBuilder, "setDeviceCredentialAllowed", function (args) {
            bio(prefix + ".setDeviceCredentialAllowed", [String(args[0])], args[0] === true ? ["device-credential"] : [], ["AUTH-05"]);
          });
        }
        if (typeof AxBuilder.setConfirmationRequired !== "undefined") {
          javaHook(AxBuilder, "setConfirmationRequired", function (args) {
            bio(prefix + ".setConfirmationRequired", [String(args[0])], args[0] === false ? ["no-confirmation"] : [], ["AUTH-04"]);
          });
        }
        javaHook(AxBuilder, "setNegativeButtonText", function (args) { bio(prefix + ".setNegativeButtonText", [xr.str(args[0])], [], ["AUTH-05"]); });
      }
    }
    if (Prompt) {
      javaHook(Prompt, "authenticate", function (args) {
        // (CancellationSignal, Executor, AuthenticationCallback) or (CryptoObject, CancellationSignal, Executor, AuthenticationCallback)
        const crypto = args.length === 4 && args[0] != null;
        bio("android.hardware.biometrics.BiometricPrompt.authenticate", ["cryptoObject=" + crypto], [crypto ? "cryptoobject" : "no-cryptoobject"], ["AUTH-04", "AUTH-05"]);
      });
      const Builder = xr.javaUse("android.hardware.biometrics.BiometricPrompt$Builder");
      if (Builder) {
        const prefix = "android.hardware.biometrics.BiometricPrompt$Builder";
        if (typeof Builder.setAllowedAuthenticators !== "undefined") {
          javaHook(Builder, "setAllowedAuthenticators", function (args) {
            const m = Number(args[0]);
            bio(prefix + ".setAllowedAuthenticators", [authenticatorsName(m)], (m & DEVICE_CREDENTIAL) ? ["device-credential"] : [], ["AUTH-05"]);
          });
        }
        if (typeof Builder.setDeviceCredentialAllowed !== "undefined") {
          javaHook(Builder, "setDeviceCredentialAllowed", function (args) {
            bio(prefix + ".setDeviceCredentialAllowed", [String(args[0])], args[0] === true ? ["device-credential"] : [], ["AUTH-05"]);
          });
        }
        if (typeof Builder.setConfirmationRequired !== "undefined") {
          javaHook(Builder, "setConfirmationRequired", function (args) {
            bio(prefix + ".setConfirmationRequired", [String(args[0])], args[0] === false ? ["no-confirmation"] : [], ["AUTH-04"]);
          });
        }
      }
    }
    const FingerprintManager = xr.javaUse("android.hardware.fingerprint.FingerprintManager");
    if (FingerprintManager) {
      javaHook(FingerprintManager, "authenticate", function (args) {
        const crypto = args[0] != null;
        bio("android.hardware.fingerprint.FingerprintManager.authenticate", ["cryptoObject=" + crypto], [crypto ? "cryptoobject" : "no-cryptoobject"], ["AUTH-04"]);
      });
    }
    hookKeyBuilder(xr.javaUse("android.security.keystore.KeyGenParameterSpec$Builder"), "android.security.keystore.KeyGenParameterSpec$Builder");
    hookKeyBuilder(xr.javaUse("android.security.keystore.KeyProtection$Builder"), "android.security.keystore.KeyProtection$Builder");
    const KeyguardManager = xr.javaUse("android.app.KeyguardManager");
    javaHook(KeyguardManager, "createConfirmDeviceCredentialIntent", function (args) {
      bio("android.app.KeyguardManager.createConfirmDeviceCredentialIntent", [xr.str(args[0])], ["device-credential"], ["AUTH-05"]);
    });

    scan();
    if (RESCAN > 0) {
      const timer = setInterval(function () {
        rescans++;
        if (rescans > MAX_RESCANS) { clearInterval(timer); return; }
        try { Java.perform(scan); } catch (e) { xr.log("debug", "재탐색 실패: " + e); }
      }, RESCAN * 1000);
    }
    xr.require(["android.security.keystore.KeyGenParameterSpec$Builder.setUserAuthenticationRequired"]);
    if (Number(xr.apiLevel || 0) >= 28) xr.require(["android.hardware.biometrics.BiometricPrompt.authenticate"]);
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
