// @xraygun name: webview_debug_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: RESILIENCE-16
// @xraygun tests: MASTG-TEST-0227
// @xraygun autorun: true
// @xraygun priority: 20
// @xraygun bridges: java
// @xraygun params: {"backtrace_frames": 8}
// @xraygun description: WebView.setWebContentsDebuggingEnabled 호출 시 인자값과 ApplicationInfo.FLAG_DEBUGGABLE 평가 결과(무조건 활성·디버그 빌드 분기 추정) 관측
// @xraygun version: 1
//
// Runtime confirmation for RESILIENCE-16 (static MASTG-TEST-0227; the verdict stays with adb.webview_debug). A true argument in a
// non-debuggable build is debug-enabled; in a debuggable build the call may sit behind a BuildConfig.DEBUG branch, so it is reported
// as debug-conditional with a longer backtrace for the reviewer. The call normally happens in Application.onCreate (spawn mode).
(function () {
  const P = xr.params || {};
  const BT = Number(P.backtrace_frames || 8);
  const FLAG_DEBUGGABLE = 2;
  let hooked = 0, failed = 0;

  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  function appInfo() {
    try {
      const app = Java.use("android.app.ActivityThread").currentApplication();
      if (app == null) return { debuggable: null, targetSdk: 0 };
      const ai = app.getApplicationInfo();
      return { debuggable: (Number(ai.flags.value) & FLAG_DEBUGGABLE) !== 0, targetSdk: Number(ai.targetSdkVersion.value) };
    } catch (e) { return { debuggable: null, targetSdk: 0 }; }
  }

  Java.perform(function () {
    const WebView = xr.javaUse("android.webkit.WebView");
    if (!WebView) { xr.progress("unsupported", { detail: "android.webkit.WebView 클래스 미발견" }); return; }
    javaHook(WebView, "setWebContentsDebuggingEnabled", function (args) {
      const enabled = args[0] === true;
      const info = appInfo();
      const tags = [];
      if (enabled) tags.push(info.debuggable === true ? "debug-conditional" : "debug-enabled");
      const argsOut = ["enabled=" + enabled, "debuggable=" + info.debuggable, "targetSdk=" + info.targetSdk, "stage=" + xr.stage];
      xr.evidence("android.webkit.WebView.setWebContentsDebuggingEnabled", argsOut, { tags: tags, test: "MASTG-TEST-0227", items: ["RESILIENCE-16"], backtrace: xr.bt(undefined, BT) });
    });
    xr.require(["android.webkit.WebView.setWebContentsDebuggingEnabled"]);
    if (xr.stage !== "early") {
      // attach 모드: Application.onCreate 의 setWebContentsDebuggingEnabled 호출은 이미 지났을 수 있다 → 부분 관측 (SEM-09)
      xr.log("warn", "attach 모드 → Application.onCreate 구간의 setWebContentsDebuggingEnabled 호출 미관측 가능, spawn 모드 권고");
      xr.progress("hooked", { hooked: hooked, failed: failed, partial: true, detail: "attach 모드: Application.onCreate 구간 미관측 가능 → spawn 모드로 재평가" });
    } else {
      xr.progress("hooked", { hooked: hooked, failed: failed });
    }
  });
})();
