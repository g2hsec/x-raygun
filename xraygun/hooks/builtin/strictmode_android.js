// @xraygun name: strictmode_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: RESILIENCE-13
// @xraygun tests: MASTG-TEST-0264
// @xraygun autorun: true
// @xraygun priority: 20
// @xraygun bridges: java
// @xraygun params: {"backtrace_frames": 6}
// @xraygun description: StrictMode.setVmPolicy/setThreadPolicy/enableDefaults 와 VmPolicy·ThreadPolicy Builder 의 penalty·detect 호출 관측 (운영 빌드 디버그 아티팩트)
// @xraygun version: 1
//
// MASTG-TEST-0264 (runtime use of StrictMode APIs). StrictMode is normally configured in Application.onCreate, so the script only
// sees it when the session was spawned; when attached late it logs that the onCreate window was not observed. Nothing is altered.
(function () {
  const P = xr.params || {};
  const BT = Number(P.backtrace_frames || 6);
  const VM_BUILDER = ["penaltyLog", "penaltyDeath", "penaltyDropBox", "penaltyListener", "detectAll", "detectLeakedSqlLiteObjects", "detectLeakedClosableObjects",
    "detectActivityLeaks", "detectCleartextNetwork", "detectFileUriExposure", "detectUntaggedSockets", "detectNonSdkApiUsage", "detectCredentialProtectedWhileLocked"];
  const THREAD_BUILDER = ["penaltyLog", "penaltyDeath", "penaltyDialog", "penaltyDropBox", "penaltyFlashScreen", "detectAll", "detectDiskReads", "detectDiskWrites",
    "detectNetwork", "detectCustomSlowCalls", "detectUnbufferedIo", "detectResourceMismatches"];
  let hooked = 0, failed = 0;

  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  function strict(api, args) {
    xr.evidence(api, args, { tags: ["strictmode"], test: "MASTG-TEST-0264", items: ["RESILIENCE-13"], backtrace: xr.bt(undefined, BT) });
  }
  function policyText(policy) {
    try { return xr.trunc(String(policy.toString()), 160); } catch (e) { return "?"; }
  }

  Java.perform(function () {
    const StrictMode = xr.javaUse("android.os.StrictMode");
    if (!StrictMode) { xr.progress("unsupported", { detail: "android.os.StrictMode 클래스 미발견" }); return; }
    javaHook(StrictMode, "setVmPolicy", function (args) { strict("android.os.StrictMode.setVmPolicy", [policyText(args[0])]); });
    javaHook(StrictMode, "setThreadPolicy", function (args) { strict("android.os.StrictMode.setThreadPolicy", [policyText(args[0])]); });
    javaHook(StrictMode, "enableDefaults", function () { strict("android.os.StrictMode.enableDefaults", []); });
    const VmBuilder = xr.javaUse("android.os.StrictMode$VmPolicy$Builder");
    if (VmBuilder) {
      VM_BUILDER.forEach(function (m) {
        if (typeof VmBuilder[m] === "undefined") return;
        javaHook(VmBuilder, m, function () { strict("android.os.StrictMode$VmPolicy$Builder." + m, []); });
      });
    }
    const ThreadBuilder = xr.javaUse("android.os.StrictMode$ThreadPolicy$Builder");
    if (ThreadBuilder) {
      THREAD_BUILDER.forEach(function (m) {
        if (typeof ThreadBuilder[m] === "undefined") return;
        javaHook(ThreadBuilder, m, function () { strict("android.os.StrictMode$ThreadPolicy$Builder." + m, []); });
      });
    }
    if (xr.stage !== "early") {
      // attach 모드: Application.onCreate 의 StrictMode 설정은 이미 지났다 → 부분 관측으로 알려 미관측이 양호 근거가 되지 않게 한다 (SEM-09)
      xr.log("warn", "attach 모드 → Application.onCreate 구간의 StrictMode 설정 미관측, spawn 모드 권고");
      xr.progress("hooked", { hooked: hooked, failed: failed, partial: true, detail: "attach 모드: Application.onCreate 구간 미관측 → spawn 모드로 재평가" });
    } else {
      xr.progress("hooked", { hooked: hooked, failed: failed });
    }
  });
})();
