// @xraygun name: webview_urlloading_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: PLATFORM-10
// @xraygun tests: MASTG-TEST-0400
// @xraygun autorun: true
// @xraygun priority: 50
// @xraygun bridges: java
// @xraygun params: {"intercept_rate": 5, "backtrace_frames": 6}
// @xraygun description: WebView.setWebViewClient 로 등록된 클라이언트의 shouldOverrideUrlLoading/shouldInterceptRequest 구현을 후킹해 URL·반환값과 핸들러 내부 Uri/URL 검사 호출(validated) 여부 관측
// @xraygun version: 1
//
// MASTG-TEST-0400 (runtime use of WebViewClient URL loading handlers, MASTG-DEMO-0158 approach). The concrete client class is hooked
// when it is registered; while a handler runs, calls to android.net.Uri / java.net.URL / URI / URLUtil accessors on the same thread
// mark the invocation validated, otherwise unvalidated (string comparisons are invisible, so unvalidated is only suggestive). A
// client that declares no override at all loads every URL and is reported unvalidated at registration time. Nothing is altered.
(function () {
  const P = xr.params || {};
  const INTERCEPT_RATE = Number(P.intercept_rate || 5);
  const BT = Number(P.backtrace_frames || 6);
  const BASE_RX = /^(android\.webkit\.WebViewClient|androidx\.webkit\.WebViewClientCompat|java\.lang\.Object)$/;
  const HANDLERS = ["shouldOverrideUrlLoading", "shouldInterceptRequest"];
  const hookedClasses = {};
  const inHandler = {};        // tid → { inspected: bool }
  let hooked = 0, failed = 0;

  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  function declaredNames(cls) {
    const names = {};
    try { cls.class.getDeclaredMethods().forEach(function (m) { names[String(m.getName())] = true; }); } catch (e) { /* ignore */ }
    return names;
  }
  function maskUrl(url) {
    if (xr.mask === "off") return xr.trunc(String(url || ""), 160);
    return xr.maskLike(xr.trunc(String(url || "").replace(/([?&][^=&#]*=)[^&#]*/g, "$1<masked>"), 160));
  }
  function urlOf(arg) {
    try {
      if (arg == null) return "null";
      if (typeof arg === "string") return arg;
      if (arg.getUrl) { const u = arg.getUrl(); return u == null ? "null" : String(u.toString()); }
      return String(arg.toString());
    } catch (e) { return "?"; }
  }
  function useClass(obj, name) {
    try { return Java.use(name); } catch (e) { /* fall back to the object's loader */ }
    try { return Java.ClassFactory.get(obj.getClass().getClassLoader()).use(name); } catch (e) { return null; }
  }
  function markInspected() {
    const h = inHandler[Process.getCurrentThreadId()];
    if (h) h.inspected = true;
  }
  function wrapHandler(cls, className, method) {
    try {
      cls[method].overloads.forEach(function (ov) {
        ov.implementation = function () {
          const tid = Process.getCurrentThreadId();
          inHandler[tid] = { inspected: false };
          let ret, thrown = null;
          try { ret = ov.apply(this, arguments); } catch (e) { thrown = e; }
          const h = inHandler[tid];
          delete inHandler[tid];
          try { record(className, method, arguments, ret, thrown, h ? h.inspected : false); } catch (e2) { xr.log("warn", method + " 관측 오류: " + e2); }
          if (thrown !== null) throw thrown;
          return ret;
        };
      });
      hooked++;
    } catch (e) { failed++; xr.log("warn", "후킹 실패: " + className + "." + method + " (" + e + ")"); }
  }
  function record(className, method, args, ret, thrown, inspected) {
    const url = urlOf(args.length > 1 ? args[1] : null);
    const tags = ["url-handler"];
    if (method === "shouldOverrideUrlLoading") tags.push(inspected ? "validated" : "unvalidated");
    else {
      if (!xr.ratelimit("intercept", INTERCEPT_RATE)) return;
      if (inspected) tags.push("validated");
    }
    const retText = thrown !== null ? "threw " + xr.trunc(String(thrown), 60) : (ret == null ? "null" : (typeof ret === "boolean" ? String(ret) : "response"));
    const argsOut = [maskUrl(url), "inspected=" + inspected];
    xr.evidence(className + "." + method, argsOut, { ret: retText, tags: tags, test: "MASTG-TEST-0400", items: ["PLATFORM-10"],
      backtrace: tags.indexOf("unvalidated") >= 0 ? xr.bt(undefined, BT) : [] });
  }
  function hookClient(client) {
    const found = { shouldOverrideUrlLoading: false, shouldInterceptRequest: false };
    let clientName = "?";
    try {
      let k = client.getClass();
      clientName = String(k.getName());
      let depth = 0;
      while (k != null && depth < 12) {
        const name = String(k.getName());
        if (BASE_RX.test(name)) break;
        const cls = useClass(client, name);
        if (cls !== null) {
          const declared = declaredNames(cls);
          HANDLERS.forEach(function (m) {
            if (!declared[m]) return;
            found[m] = true;
            if (hookedClasses[name + "." + m]) return;
            hookedClasses[name + "." + m] = true;
            wrapHandler(cls, name, m);
          });
        }
        k = k.getSuperclass();
        depth++;
      }
    } catch (e) { xr.log("warn", "WebViewClient 클래스 조사 실패: " + e); }
    const tags = ["url-handler"];
    if (!found.shouldOverrideUrlLoading) tags.push("unvalidated");
    const args = [clientName, "shouldOverrideUrlLoading=" + found.shouldOverrideUrlLoading, "shouldInterceptRequest=" + found.shouldInterceptRequest];
    xr.evidence("android.webkit.WebView.setWebViewClient", args, { tags: tags, test: "MASTG-TEST-0400", items: ["PLATFORM-10"], backtrace: xr.bt(undefined, BT) });
  }

  Java.perform(function () {
    const WebView = xr.javaUse("android.webkit.WebView");
    if (!WebView) { xr.progress("unsupported", { detail: "android.webkit.WebView 클래스 미발견" }); return; }
    javaHook(WebView, "setWebViewClient", function (args) { if (args[0] != null) hookClient(args[0]); });

    // inspection markers: abstract Uri accessors live on the private subclasses, the rest on the public classes
    ["android.net.Uri$StringUri", "android.net.Uri$HierarchicalUri", "android.net.Uri$OpaqueUri"].forEach(function (name) {
      const cls = xr.javaUse(name);
      if (!cls) return;
      const declared = declaredNames(cls);
      ["getHost", "getScheme", "getPath", "getAuthority", "getPathSegments"].forEach(function (m) {
        if (!declared[m]) return;
        javaHook(cls, m, function () { markInspected(); });
      });
    });
    const Uri = xr.javaUse("android.net.Uri");
    ["getQueryParameter", "getLastPathSegment", "isHierarchical", "isOpaque"].forEach(function (m) {
      if (!Uri || typeof Uri[m] === "undefined") return;
      javaHook(Uri, m, function () { markInspected(); });
    });
    const URL = xr.javaUse("java.net.URL");
    ["getHost", "getProtocol", "getPath"].forEach(function (m) { javaHook(URL, m, function () { markInspected(); }); });
    const URI = xr.javaUse("java.net.URI");
    ["getHost", "getScheme", "getPath"].forEach(function (m) { javaHook(URI, m, function () { markInspected(); }); });
    const URLUtil = xr.javaUse("android.webkit.URLUtil");
    ["isHttpsUrl", "isHttpUrl", "isNetworkUrl", "isValidUrl", "isFileUrl", "isContentUrl", "isJavaScriptUrl"].forEach(function (m) {
      if (!URLUtil || typeof URLUtil[m] === "undefined") return;
      javaHook(URLUtil, m, function () { markInspected(); });
    });
    xr.require(["android.webkit.WebView.setWebViewClient"]);
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
