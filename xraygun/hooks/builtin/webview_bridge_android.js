// @xraygun name: webview_bridge_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: PLATFORM-08
// @xraygun tests: MASTG-TEST-0334
// @xraygun autorun: true
// @xraygun priority: 50
// @xraygun bridges: java
// @xraygun params: {"js_rate": 5, "backtrace_frames": 6}
// @xraygun description: addJavascriptInterface(이름·@JavascriptInterface 메서드 목록)·removeJavascriptInterface·addWebMessageListener(허용 출처)·evaluateJavascript·javascript: 로드(앞 120자) 관측, targetSdk 17 미만 전체 공개 메모
// @xraygun version: 1
//
// Evidence for the static MASTG-TEST-0334 (native code exposed through WebViews). The exposed method list is read by reflection
// (methods carrying @android.webkit.JavascriptInterface; every public method below targetSdk 17). Scripts pushed into the page are
// reported by their first 120 characters only, masked and rate limited. Nothing is altered.
(function () {
  const P = xr.params || {};
  const JS_RATE = Number(P.js_rate || 5);
  const BT = Number(P.backtrace_frames || 6);
  let targetSdk = 0;
  let hooked = 0, failed = 0;

  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  function className(obj) {
    try { return obj == null ? "null" : String(obj.getClass().getName()); } catch (e) { return xr.str(obj); }
  }
  function exposedMethods(obj, annotation) {
    const names = [];
    try {
      const all = obj.getClass().getMethods();
      for (let i = 0; i < all.length && names.length < 24; i++) {
        const m = all[i];
        let annotated = false;
        try { annotated = annotation ? m.isAnnotationPresent(annotation.class) === true : false; } catch (e) { annotated = false; }
        if (annotated || (targetSdk > 0 && targetSdk < 17)) names.push(String(m.getName()));
      }
    } catch (e) { names.push("?"); }
    return names;
  }
  function scriptEvent(api, text) {
    if (!xr.ratelimit("js", JS_RATE)) return;
    const head = xr.maskLike(xr.trunc(String(text || "").replace(/\s+/g, " "), 120));
    xr.evidence(api, [head], { tags: ["bridge"], test: "MASTG-TEST-0334", items: ["PLATFORM-08"] });
  }

  Java.perform(function () {
    const WebView = xr.javaUse("android.webkit.WebView");
    if (!WebView) { xr.progress("unsupported", { detail: "android.webkit.WebView 클래스 미발견" }); return; }
    try {
      const app = Java.use("android.app.ActivityThread").currentApplication();
      if (app != null) targetSdk = Number(app.getApplicationInfo().targetSdkVersion.value);
    } catch (e) { targetSdk = 0; }
    const JsAnnotation = xr.javaUse("android.webkit.JavascriptInterface");
    javaHook(WebView, "addJavascriptInterface", function (args) {
      const methods = exposedMethods(args[0], JsAnnotation);
      const note = targetSdk > 0 && targetSdk < 17 ? "targetSdk=" + targetSdk + " (public 메서드 전체 노출)" : "targetSdk=" + targetSdk;
      const argsOut = ["name=" + xr.str(args[1]), "class=" + className(args[0]), "methods=" + methods.join(","), note];
      xr.evidence("android.webkit.WebView.addJavascriptInterface", argsOut, { tags: ["bridge"], test: "MASTG-TEST-0334", items: ["PLATFORM-08"], backtrace: xr.bt(undefined, BT) });
    });
    javaHook(WebView, "removeJavascriptInterface", function (args) {
      xr.evidence("android.webkit.WebView.removeJavascriptInterface", ["name=" + xr.str(args[0])], { tags: ["bridge"], test: "MASTG-TEST-0334", items: ["PLATFORM-08"] });
    });
    javaHook(WebView, "evaluateJavascript", function (args) { scriptEvent("android.webkit.WebView.evaluateJavascript", args[0]); });
    javaHook(WebView, "loadUrl", function (args) {
      const url = xr.str(args[0]);
      if (/^\s*javascript:/i.test(url)) scriptEvent("android.webkit.WebView.loadUrl", url);
    });
    const WebViewCompat = xr.javaUse("androidx.webkit.WebViewCompat");
    if (WebViewCompat && typeof WebViewCompat.addWebMessageListener !== "undefined") {
      javaHook(WebViewCompat, "addWebMessageListener", function (args) {
        let origins = "?";
        try { origins = Array.prototype.map.call(args[2].toArray(), String).join(","); } catch (e) { origins = xr.str(args[2]); }
        const argsOut = ["name=" + xr.str(args[1]), "origins=" + xr.maskLike(xr.trunc(origins, 120)), "listener=" + className(args[3])];
        xr.evidence("androidx.webkit.WebViewCompat.addWebMessageListener", argsOut, { tags: ["bridge", "message-listener"], test: "MASTG-TEST-0334", items: ["PLATFORM-08"],
          backtrace: xr.bt(undefined, BT) });
      });
    }
    if (typeof WebView.addWebMessageListener !== "undefined") {
      javaHook(WebView, "addWebMessageListener", function (args) {
        let origins = "?";
        try { origins = Array.prototype.map.call(args[1].toArray(), String).join(","); } catch (e) { origins = xr.str(args[1]); }
        const argsOut = ["name=" + xr.str(args[0]), "origins=" + xr.maskLike(xr.trunc(origins, 120)), "listener=" + className(args[2])];
        xr.evidence("android.webkit.WebView.addWebMessageListener", argsOut, { tags: ["bridge", "message-listener"], test: "MASTG-TEST-0334", items: ["PLATFORM-08"] });
      });
    }
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
