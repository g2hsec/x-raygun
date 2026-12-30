// @xraygun name: webview_settings_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: PLATFORM-09
// @xraygun tests: MASTG-TEST-0251, MASTG-TEST-0253
// @xraygun autorun: true
// @xraygun priority: 50
// @xraygun bridges: java
// @xraygun params: {"snapshot_seconds": 15, "max_snapshots": 40, "rate": 10, "backtrace_frames": 6}
// @xraygun description: WebSettings setter(JavaScript·파일/콘텐츠 접근·mixed content·SafeBrowsing·DOM Storage) 호출, WebView.loadUrl/loadData/postUrl 스킴, UI 스레드 주기 스냅샷(getter 상태 JSON 파일) 관측, JS 활성+파일 출처 제한 해제 조합 태그
// @xraygun version: 1
//
// MASTG-TEST-0251/0253 (content provider and local file access APIs in WebViews, MASTG-DEMO-0030). android.webkit.WebSettings is
// abstract, so the concrete provider class (ContentSettingsAdapter) is resolved from the first WebView.getSettings() return value and
// hooked through its own class loader. Combination rule (SEM-13, MASTG-TEST-0250/0252): file-access-combo when JavaScript is enabled
// together with an explicitly relaxed file-origin flag (setAllowFileAccessFromFileURLs / setAllowUniversalAccessFromFileURLs = true), or
// when file:// content is loaded while such a flag is effective by default. File access or a loaded file:// page (the app's own
// android_asset) alone is only file-access and file-load (review). A setting the app never changed has the default of its targetSdk,
// read when it is needed because no Application exists yet right after spawn. content-access-combo when JavaScript is enabled and
// content:// is loaded while content access and universal access are effective. Snapshots read the
// getters of every live WebView on the UI thread (Handler.post) and are written as webview_settings_<ts>.json when they change.
// Nothing is altered.
(function () {
  const P = xr.params || {};
  const SNAPSHOT = Number(P.snapshot_seconds === undefined ? 15 : P.snapshot_seconds);
  const MAX_SNAPSHOTS = Number(P.max_snapshots || 40);
  const RATE = Number(P.rate || 10);
  const BT = Number(P.backtrace_frames || 6);
  const SETTERS = { setJavaScriptEnabled: "js", setAllowFileAccess: "fileAccess", setAllowFileAccessFromFileURLs: "fileUrl", setAllowUniversalAccessFromFileURLs: "universal",
    setAllowContentAccess: "content", setMixedContentMode: "mixed", setSafeBrowsingEnabled: "safeBrowsing", setDomStorageEnabled: "domStorage", setDatabaseEnabled: "database",
    setSavePassword: "savePassword", setGeolocationEnabled: "geolocation", setJavaScriptCanOpenWindowsAutomatically: "jsOpenWindows" };
  const SETTER_TAGS = { js: "js-on", fileAccess: "file-access", fileUrl: "file-url-access", universal: "universal-access", content: "content-access" };
  const MIXED = { "0": "MIXED_CONTENT_ALWAYS_ALLOW", "1": "MIXED_CONTENT_NEVER_ALLOW", "2": "MIXED_CONTENT_COMPATIBILITY_MODE" };
  const URL_RX = /^\s*([a-z][a-z0-9+.-]*):(?:\/\/([^\/?#]*))?([^?#]*)/i;
  const states = {};             // identityHashCode(WebSettings) → state
  const hookedSettingsClasses = {};
  const pending = [];
  let targetSdk = 0, snapshots = 0, lastSnapshotHash = null, Runner = null, handler = null;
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
  function stateFor(key) {
    if (!states[key]) states[key] = { js: false, fileUrl: null, universal: null, content: null, schemes: {}, reported: {} };
    return states[key];
  }
  function appTargetSdk() {
    // spawn 직후에는 Application 이 아직 없어 읽지 못한다 → 알게 될 때까지 쓰는 시점에 다시 읽는다
    if (targetSdk > 0) return targetSdk;
    try {
      const app = Java.use("android.app.ActivityThread").currentApplication();
      if (app != null) targetSdk = Number(app.getApplicationInfo().targetSdkVersion.value) || 0;
    } catch (e) { targetSdk = 0; }
    if (targetSdk > 0) xr.log("info", "WebView 기본값 (targetSdk=" + targetSdk + "): allowFileAccess=" + byDefault("fileAccess") + ", fromFileURLs=" + byDefault("fileUrl") + ", contentAccess=" + byDefault("content"));
    return targetSdk;
  }
  function byDefault(k) {
    // 앱이 정하지 않은 설정의 기본값. targetSdk 를 모르는 동안의 파일 접근은 허용으로 가정하지 않는다(file-load 는 그대로 남는다)
    if (k === "content") return true;
    const sdk = appTargetSdk();
    return sdk > 0 && sdk < (k === "fileAccess" ? 30 : 16);
  }
  function effective(st, k) { return st[k] === null ? byDefault(k) : st[k]; }
  function combos(st, loadScheme) {
    const out = [];
    const relaxedOrigin = st.fileUrl === true || st.universal === true;           // file 출처 격리 해제 플래그 (로드 없이도 조합)
    const loadedFile = loadScheme === "file" || st.schemes.file > 0;
    if (st.js && (relaxedOrigin || (loadedFile && (effective(st, "fileUrl") || effective(st, "universal"))))) out.push("file-access-combo");
    const loadedContent = loadScheme === "content" || st.schemes.content > 0;
    if (st.js && loadedContent && effective(st, "content") && effective(st, "universal")) out.push("content-access-combo");
    return out;
  }
  function valueText(key, v) {
    if (key === "mixed") return (MIXED[String(v)] || "mode") + " (" + v + ")";
    return String(v);
  }
  function onSetter(name, key, value, self) {
    const id = identity(self), st = stateFor(id);
    if (key === "js" || key === "fileUrl" || key === "universal" || key === "content") st[key] = value === true;
    const tags = ["webview-setting"];
    if (SETTER_TAGS[key] && value === true) tags.push(SETTER_TAGS[key]);
    combos(st, null).forEach(function (t) { if (!st.reported[t]) { st.reported[t] = true; tags.push(t); } });
    const args = ["settings=" + id, name + "=" + valueText(key, value)];
    xr.evidence("android.webkit.WebSettings." + name, args, { tags: tags, test: key === "content" ? "MASTG-TEST-0251" : "MASTG-TEST-0253", items: ["PLATFORM-09"],
      backtrace: tags.length > 1 ? xr.bt(undefined, BT) : [] });
  }
  function hookSettingsClass(settings) {
    let name = null;
    try { name = String(settings.getClass().getName()); } catch (e) { return; }
    if (hookedSettingsClasses[name]) return;
    hookedSettingsClasses[name] = true;
    let cls = null;
    try { cls = Java.use(name); } catch (e) { cls = null; }
    if (cls === null) {
      try { cls = Java.ClassFactory.get(settings.getClass().getClassLoader()).use(name); } catch (e) { xr.log("warn", "WebSettings 구현 클래스 접근 실패: " + name + " (" + e + ")"); return; }
    }
    let n = 0;
    Object.keys(SETTERS).forEach(function (setter) {
      if (typeof cls[setter] === "undefined") return;
      const key = SETTERS[setter];
      if (javaHook(cls, setter, function (args, ret, self) { onSetter(setter, key, args[0], self); })) n++;
    });
    xr.log("info", "WebSettings 구현 클래스 후킹: " + name + " (setter " + n + "개)");
  }
  function loadEvent(api, url, self, scheme) {
    let st = null, id = "?";
    try { const s = self.getSettings(); id = identity(s); st = stateFor(id); } catch (e) { st = null; }
    const m = URL_RX.exec(url || "");
    const sch = scheme || (m ? m[1].toLowerCase() : "unknown");
    if (sch === "javascript") return;          // bridge replies are webview_bridge_android's subject
    appTargetSdk();                             // 페이지를 여는 시점에는 Application 이 있다
    if (st) st.schemes[sch] = (st.schemes[sch] || 0) + 1;
    if (!xr.ratelimit("load", RATE)) return;
    const tags = [];
    if (sch === "file") tags.push("file-load");
    if (sch === "content") tags.push("content-load");
    if (st) combos(st, sch).forEach(function (t) { if (tags.indexOf(t) < 0 && (sch === "file" || sch === "content")) tags.push(t); });
    const shown = xr.mask === "off" && url ? xr.trunc(url, 120) : m ? sch + "://" + xr.maskLike(m[2] || "") + xr.maskLike(xr.trunc(m[3] || "", 60)) : sch;
    const args = ["settings=" + id, shown];
    xr.evidence(api, args, { tags: tags, test: sch === "content" ? "MASTG-TEST-0251" : "MASTG-TEST-0253", items: ["PLATFORM-09"],
      backtrace: tags.length ? xr.bt(undefined, BT) : [] });
  }
  // A Runnable still queued on the main looper would run after its native code is gone and crash the app.
  xr.onRelease(function () { pending.length = 0; if (handler !== null) handler.removeCallbacksAndMessages(null); });
  function mainThread(fn) {
    try {
      if (Runner === null) {
        Runner = Java.registerClass({ name: "com.xraygun.hooks.WebViewSettingsRunnable", implements: [Java.use("java.lang.Runnable")],
          methods: { run: function () { const f = pending.shift(); if (f) { try { f(); } catch (e) { xr.log("warn", "스냅샷 오류: " + e); } } } } });
      }
      if (handler === null) {
        const Handler = Java.use("android.os.Handler"), Looper = Java.use("android.os.Looper");
        handler = Handler.$new.overload("android.os.Looper").call(Handler, Looper.getMainLooper());
      }
      pending.push(fn);
      handler.post(Runner.$new());
      return true;
    } catch (e) {
      pending.length = 0;
      try { Java.scheduleOnMainThread(fn); return true; } catch (e2) { xr.log("warn", "UI 스레드 예약 실패: " + e2); return false; }
    }
  }
  function withoutQuery(u) { return xr.redact(xr.trunc(String(u).replace(/\?.*$/, "?…"), 120)); }
  function snapshotRows(handles) {
    const rows = [];
    handles.forEach(function (wv) {
      try {
        const s = wv.getSettings();
        const id = identity(s), st = stateFor(id);
        const row = { instance: id, javaScriptEnabled: s.getJavaScriptEnabled() === true, allowFileAccess: s.getAllowFileAccess() === true,
          allowFileAccessFromFileURLs: s.getAllowFileAccessFromFileURLs() === true, allowUniversalAccessFromFileURLs: s.getAllowUniversalAccessFromFileURLs() === true,
          allowContentAccess: s.getAllowContentAccess() === true, mixedContentMode: Number(s.getMixedContentMode()), domStorageEnabled: s.getDomStorageEnabled() === true,
          databaseEnabled: s.getDatabaseEnabled() === true, safeBrowsingEnabled: null, url: "", loadedSchemes: Object.keys(st.schemes) };
        try { row.safeBrowsingEnabled = s.getSafeBrowsingEnabled() === true; } catch (e) { row.safeBrowsingEnabled = null; }
        try { const u = wv.getUrl(); row.url = u == null ? "" : (xr.mask === "off" ? xr.trunc(String(u), 120) : withoutQuery(u)); } catch (e) { row.url = ""; }
        rows.push(row);
        hookSettingsClass(s);
      } catch (e) { xr.log("debug", "WebView 설정 읽기 실패: " + e); }
      try { wv.$dispose(); } catch (e) { /* ignore */ }
    });
    return rows;
  }
  function reportSnapshot(rows) {
    const text = JSON.stringify(rows, null, 1);
    // 변화 판단은 질의를 뺀 URL 로 한다 (표시 방식과 무관하게 같은 스냅샷 수)
    const basis = JSON.stringify(rows, function (k, v) { return k === "url" ? withoutQuery(v) : v; });
    const digest = xr.hash(basis) || basis;
    if (digest === lastSnapshotHash) return;
    lastSnapshotHash = digest;
    xr.send("file", { name: "webview_settings_" + Date.now() + ".json", mime: "application/json", size: text.length, items: ["PLATFORM-09"],
      note: "WebView 인스턴스 " + rows.length + "개 설정 스냅샷 (getter 값, UI 스레드)", extra: { text: text } });
    rows.forEach(function (r) {
      const st = stateFor(r.instance);
      const tags = ["webview-setting"];
      if (r.javaScriptEnabled && (r.allowFileAccessFromFileURLs || r.allowUniversalAccessFromFileURLs)) tags.push("file-access-combo");
      if (r.javaScriptEnabled && r.allowContentAccess && r.allowUniversalAccessFromFileURLs && st.schemes.content > 0) tags.push("content-access-combo");
      const args = ["settings=" + r.instance, "js=" + r.javaScriptEnabled, "fileAccess=" + r.allowFileAccess, "fileUrl=" + r.allowFileAccessFromFileURLs,
        "universal=" + r.allowUniversalAccessFromFileURLs, "content=" + r.allowContentAccess, "mixed=" + (MIXED[String(r.mixedContentMode)] || r.mixedContentMode),
        "safeBrowsing=" + r.safeBrowsingEnabled, "schemes=" + r.loadedSchemes.join(","), "url=" + r.url];
      xr.evidence("android.webkit.WebSettings.snapshot", args, { tags: tags, test: "MASTG-TEST-0253", items: ["PLATFORM-09"] });
    });
  }
  function snapshot() {
    if (snapshots >= MAX_SNAPSHOTS) return;
    const handles = [];
    try {
      Java.choose("android.webkit.WebView", { onMatch: function (wv) { if (handles.length < 16) handles.push(Java.retain(wv)); }, onComplete: function () { } });
    } catch (e) { xr.log("debug", "WebView 인스턴스 열거 실패: " + e); return; }
    if (!handles.length) return;
    snapshots++;
    mainThread(function () { reportSnapshot(snapshotRows(handles)); });
  }

  Java.perform(function () {
    const WebView = xr.javaUse("android.webkit.WebView");
    if (!WebView) { xr.progress("unsupported", { detail: "android.webkit.WebView 클래스 미발견" }); return; }
    javaHook(WebView, "getSettings", function (args, ret) { if (ret != null) hookSettingsClass(ret); });
    javaHook(WebView, "loadUrl", function (args, ret, self) { loadEvent("android.webkit.WebView.loadUrl", xr.str(args[0]), self, null); });
    javaHook(WebView, "postUrl", function (args, ret, self) { loadEvent("android.webkit.WebView.postUrl", xr.str(args[0]), self, null); });
    javaHook(WebView, "loadData", function (args, ret, self) { loadEvent("android.webkit.WebView.loadData", "data:" + xr.str(args[1]), self, "data"); });
    javaHook(WebView, "loadDataWithBaseURL", function (args, ret, self) {
      const base = args[0] == null ? "" : xr.str(args[0]);
      loadEvent("android.webkit.WebView.loadDataWithBaseURL", base || "data:", self, base ? null : "data");
    });
    if (SNAPSHOT > 0) {
      setInterval(function () { try { Java.perform(snapshot); } catch (e) { xr.log("debug", "스냅샷 예약 실패: " + e); } }, SNAPSHOT * 1000);
    }
    appTargetSdk();
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
