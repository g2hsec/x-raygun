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
// sees it when the session was spawned; when attached late it logs that the onCreate window was not observed. Calls made by the Android
// framework or the system WebView are skipped: they happen in every app. Calls made by Firebase, Google Play services and AndroidX, which set
// policies in release builds too, are recorded as strictmode-lib. Only calls that switch reporting on (penalty*, detectAll, enableDefaults) are
// strictmode; setting a policy or a single detect* is strictmode-policy, because permitAll and restoring the previous policy go the same way and
// report nothing. Builder.build adds penaltyLog itself when a policy detects without a penalty. Nothing is altered.
(function () {
  const P = xr.params || {};
  const BT = Number(P.backtrace_frames || 6);
  const VM_BUILDER = ["penaltyLog", "penaltyDeath", "penaltyDropBox", "penaltyListener", "detectAll", "detectLeakedSqlLiteObjects", "detectLeakedClosableObjects",
    "detectActivityLeaks", "detectCleartextNetwork", "detectFileUriExposure", "detectUntaggedSockets", "detectNonSdkApiUsage", "detectCredentialProtectedWhileLocked"];
  const THREAD_BUILDER = ["penaltyLog", "penaltyDeath", "penaltyDialog", "penaltyDropBox", "penaltyFlashScreen", "detectAll", "detectDiskReads", "detectDiskWrites",
    "detectNetwork", "detectCustomSlowCalls", "detectUnbufferedIo", "detectResourceMismatches"];
  // Android 프레임워크(LoadedApk·QueuedWork 등)와 시스템 WebView 는 모든 앱의 프로세스 안에서 StrictMode 정책을 잠시 바꿨다가 되돌린다
  const WEBVIEW_RX = /^org\.chromium\.|\(chromium-/;                       // 시스템 WebView 는 GMS 등의 라이브러리도 함께 담고 있다
  const PLATFORM_RX = /^(android\.|com\.android\.)/;
  const LIBRARY_RX = /^(androidx\.|android\.support\.|com\.google\.(firebase|android\.(gms|play|datatransport))\.)|\(:com\.google\.android\.gms/;
  const SELF_RX = /^(android\.os\.StrictMode\b|java\.|javax\.|jdk\.|dalvik\.|libcore\.|sun\.)/;
  // 위반을 알리도록 켜는 호출. penaltyListener 는 앱의 코드에만 알리므로 아니다
  const REPORTS_RX = /\.(?:penalty(?!Listener)\w+|detectAll|enableDefaults)$/;
  let hooked = 0, failed = 0, skipped = 0;

  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  function callerOf(frames) {
    // 정책을 직접 바꾼 코드: StrictMode 자신과 대신 불러 주는 java.* (리플렉션·라이브러리 로드) 다음 프레임. 호출 위치를 모르면 앱 호출로 둔다
    for (let i = 0; i < frames.length; i++) {
      const f = String(frames[i]).replace(/^\s*at\s+/, "");
      if (SELF_RX.test(f)) continue;
      if (xr.package && f.indexOf(xr.package + ".") === 0) return "app";      // com.android. 로 시작하는 앱 패키지
      if (WEBVIEW_RX.test(f)) return "platform";
      if (LIBRARY_RX.test(f)) return "library";
      return PLATFORM_RX.test(f) ? "platform" : "app";
    }
    return "app";
  }
  function strict(api, args) {
    const frames = xr.bt(undefined, BT);
    const caller = callerOf(frames);
    if (caller === "platform") {
      if (skipped++ === 0) xr.log("info", "Android 프레임워크·시스템 WebView 의 StrictMode 호출은 앱의 설정이 아니므로 집계 제외");
      return;
    }
    const tags = caller === "library" ? ["strictmode-lib"] : REPORTS_RX.test(api) ? ["strictmode"] : ["strictmode-policy"];
    xr.evidence(api, args, { tags: tags, test: "MASTG-TEST-0264", items: ["RESILIENCE-13"], backtrace: frames });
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
    xr.require(["android.os.StrictMode.setVmPolicy", "android.os.StrictMode.setThreadPolicy", "android.os.StrictMode.enableDefaults"]);
    if (xr.stage !== "early") {
      // attach 모드: Application.onCreate 의 StrictMode 설정은 이미 지났다 → 부분 관측으로 알려 미관측이 양호 근거가 되지 않게 한다 (SEM-09)
      xr.log("warn", "attach 모드 → Application.onCreate 구간의 StrictMode 설정 미관측, spawn 모드 권고");
      xr.progress("hooked", { hooked: hooked, failed: failed, partial: true, detail: "attach 모드: Application.onCreate 구간 미관측 → spawn 모드로 재평가" });
    } else {
      xr.progress("hooked", { hooked: hooked, failed: failed });
    }
  });
})();
