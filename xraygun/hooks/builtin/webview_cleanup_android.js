// @xraygun name: webview_cleanup_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: PLATFORM-09
// @xraygun tests: MASTG-TEST-0320
// @xraygun autorun: true
// @xraygun priority: 51
// @xraygun bridges: java
// @xraygun params: {"backtrace_frames": 6}
// @xraygun description: WebSettings 저장소 활성(storage-on)·쿠키 수락, clearCache·clearHistory·clearFormData·WebStorage.deleteAllData·removeAllCookies 정리 호출(cleanup), WebView.destroy·Activity.onDestroy 시점 정리 미호출 관측
// @xraygun version: 1
//
// MASTG-TEST-0320 (WebViews not cleaning up sensitive data, MASTG-DEMO-0082). The provider classes behind WebSettings, CookieManager,
// WebStorage and WebViewDatabase are resolved lazily from getSettings()/getInstance() return values (and from already loaded
// com.android.webview.chromium classes) so the WebView is never initialised by this script. no-cleanup-at-destroy is reported on
// WebView.destroy / Activity.onDestroy when storage was enabled and no cleanup API ran afterwards; whether app_webview/ still holds
// data is read from the device by the adb.* checks, not here.
(function () {
  const P = xr.params || {};
  const BT = Number(P.backtrace_frames || 6);
  const STORAGE_SETTERS = ["setDomStorageEnabled", "setDatabaseEnabled", "setAppCacheEnabled", "setSaveFormData", "setSavePassword"];
  const COOKIE_ON = ["setAcceptCookie", "setAcceptThirdPartyCookies"];
  const COOKIE_CLEANUP = ["removeAllCookies", "removeAllCookie", "removeSessionCookies", "removeSessionCookie", "flush"];
  const STORAGE_CLEANUP = ["deleteAllData", "deleteOrigin"];
  const DB_CLEANUP = ["clearFormData", "clearHttpAuthUsernamePassword", "clearUsernamePassword"];
  const WEBVIEW_CLEANUP = ["clearCache", "clearHistory", "clearFormData", "clearSslPreferences"];
  const LOAD_NO_CACHE = 2;
  const hookedClasses = {};
  let storageOnAt = 0, lastCleanupAt = 0, webViewSeen = false;
  const storageWhy = {};
  let hooked = 0, failed = 0;

  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  function identity(obj) {
    try { return String(obj.hashCode()); } catch (e) { return "0"; }
  }
  function storageOn(api, args) {
    storageOnAt = Date.now();
    storageWhy[api] = true;
    xr.evidence(api, args, { tags: ["storage-on"], test: "MASTG-TEST-0320", items: ["PLATFORM-09"] });
  }
  function cleanup(api, args) {
    lastCleanupAt = Date.now();
    xr.evidence(api, args, { tags: ["cleanup"], test: "MASTG-TEST-0320", items: ["PLATFORM-09"], backtrace: xr.bt(undefined, BT) });
  }
  function destroyed(api, subject) {
    if (!webViewSeen) return;
    const pendingCleanup = storageOnAt > 0 && lastCleanupAt < storageOnAt;
    const tags = pendingCleanup ? ["no-cleanup-at-destroy"] : [];
    const args = [subject, "storageEnabled=" + (storageOnAt > 0), "cleanupAfterEnable=" + (storageOnAt > 0 && lastCleanupAt >= storageOnAt), "enabledBy=" + Object.keys(storageWhy).join(",")];
    xr.evidence(api, args, { tags: tags, test: "MASTG-TEST-0320", items: ["PLATFORM-09"], backtrace: pendingCleanup ? xr.bt(undefined, BT) : [] });
  }
  function resolve(instance, label) {
    let name = null;
    try { name = String(instance.getClass().getName()); } catch (e) { return null; }
    if (hookedClasses[name]) return null;
    hookedClasses[name] = true;
    let cls = null;
    try { cls = Java.use(name); } catch (e) { cls = null; }
    if (cls === null) {
      try { cls = Java.ClassFactory.get(instance.getClass().getClassLoader()).use(name); } catch (e) { xr.log("warn", label + " 구현 클래스 접근 실패: " + name + " (" + e + ")"); return null; }
    }
    xr.log("info", label + " 구현 클래스 후킹: " + name);
    return { name: name, cls: cls };
  }
  function hookSettings(settings) {
    const r = resolve(settings, "WebSettings");
    if (!r) return;
    STORAGE_SETTERS.forEach(function (m) {
      if (typeof r.cls[m] === "undefined") return;
      javaHook(r.cls, m, function (args, ret, self) {
        if (args[0] !== true) return;
        storageOn("android.webkit.WebSettings." + m, ["settings=" + identity(self), "true"]);
      });
    });
    if (typeof r.cls.setCacheMode !== "undefined") {
      javaHook(r.cls, "setCacheMode", function (args, ret, self) {
        const mode = Number(args[0]);
        if (mode === LOAD_NO_CACHE) return;
        storageOn("android.webkit.WebSettings.setCacheMode", ["settings=" + identity(self), "mode=" + mode]);
      });
    }
  }
  function hookCookieManager(cm) {
    const r = resolve(cm, "CookieManager");
    if (!r) return;
    COOKIE_ON.forEach(function (m) {
      if (typeof r.cls[m] === "undefined") return;
      javaHook(r.cls, m, function (args) {
        const flag = args[args.length - 1];
        if (flag !== true) return;
        storageOn("android.webkit.CookieManager." + m, ["true"]);
      });
    });
    COOKIE_CLEANUP.forEach(function (m) {
      if (typeof r.cls[m] === "undefined") return;
      javaHook(r.cls, m, function () { cleanup("android.webkit.CookieManager." + m, []); });
    });
  }
  function hookWebStorage(ws) {
    const r = resolve(ws, "WebStorage");
    if (!r) return;
    STORAGE_CLEANUP.forEach(function (m) {
      if (typeof r.cls[m] === "undefined") return;
      javaHook(r.cls, m, function (args) { cleanup("android.webkit.WebStorage." + m, args.map(xr.str)); });
    });
  }
  function hookWebViewDatabase(db) {
    const r = resolve(db, "WebViewDatabase");
    if (!r) return;
    DB_CLEANUP.forEach(function (m) {
      if (typeof r.cls[m] === "undefined") return;
      javaHook(r.cls, m, function () { cleanup("android.webkit.WebViewDatabase." + m, []); });
    });
  }
  function hookLoadedProviderClasses() {
    // providers already initialised before attach: find the chromium adapters among loaded classes (MASTG-DEMO-0082 approach)
    const patterns = { "com.android.webview.chromium.*!deleteAllData/u": hookWebStorage, "com.android.webview.chromium.*!removeAllCookies/u": hookCookieManager,
      "com.android.webview.chromium.*!clearHttpAuthUsernamePassword/u": hookWebViewDatabase, "com.android.webview.chromium.*!setDomStorageEnabled/u": hookSettings };
    Object.keys(patterns).forEach(function (pattern) {
      try {
        Java.enumerateMethods(pattern).forEach(function (group) {
          group.classes.forEach(function (c) {
            if (hookedClasses[c.name]) return;
            let cls = null;
            try { cls = Java.ClassFactory.get(group.loader).use(c.name); } catch (e) { cls = null; }
            if (cls === null) return;
            const fake = { getClass: function () { return { getName: function () { return c.name; }, getClassLoader: function () { return group.loader; } }; } };
            patterns[pattern](fake);
          });
        });
      } catch (e) { /* enumerateMethods unavailable or no match */ }
    });
  }

  Java.perform(function () {
    const WebView = xr.javaUse("android.webkit.WebView");
    if (!WebView) { xr.progress("unsupported", { detail: "android.webkit.WebView 클래스 미발견" }); return; }
    javaHook(WebView, "getSettings", function (args, ret) { webViewSeen = true; if (ret != null) hookSettings(ret); });
    WEBVIEW_CLEANUP.forEach(function (m) {
      javaHook(WebView, m, function (args, ret, self) { cleanup("android.webkit.WebView." + m, ["webview=" + identity(self)].concat(args.map(xr.str))); });
    });
    javaHook(WebView, "destroy", function (args, ret, self) { destroyed("android.webkit.WebView.destroy", "webview=" + identity(self)); });
    const CookieManager = xr.javaUse("android.webkit.CookieManager");
    javaHook(CookieManager, "getInstance", function (args, ret) { if (ret != null) hookCookieManager(ret); });
    const WebStorage = xr.javaUse("android.webkit.WebStorage");
    javaHook(WebStorage, "getInstance", function (args, ret) { if (ret != null) hookWebStorage(ret); });
    const WebViewDatabase = xr.javaUse("android.webkit.WebViewDatabase");
    javaHook(WebViewDatabase, "getInstance", function (args, ret) { if (ret != null) hookWebViewDatabase(ret); });
    const Instrumentation = xr.javaUse("android.app.Instrumentation");
    javaHook(Instrumentation, "callActivityOnDestroy", function (args) {
      let name = "?";
      try { name = String(args[0].getClass().getName()); } catch (e) { name = "?"; }
      destroyed("android.app.Activity.onDestroy", name);
    });
    hookLoadedProviderClasses();
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
