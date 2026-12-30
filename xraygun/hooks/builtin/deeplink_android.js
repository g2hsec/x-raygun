// @xraygun name: deeplink_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: PLATFORM-01
// @xraygun tests: MASTG-TEST-0394
// @xraygun autorun: true
// @xraygun priority: 50
// @xraygun bridges: java
// @xraygun params: {"rate": 20, "recent_limit": 16, "backtrace_frames": 6}
// @xraygun description: Activity 생성·onNewIntent·getIntent 의 데이터 URI(스킴·호스트·경로·파라미터) 관측, Uri 파싱 호출(parsed)과 딥링크 유래 WebView.loadUrl(webview-redirect) 상관
// @xraygun version: 1
//
// MASTG-TECH-0173 (monitoring deep link handlers at runtime, prescribed by MASTG-TEST-0394). Intents are read on the framework path
// (Instrumentation.callActivityOnCreate/callActivityOnNewIntent) so activities that skip super calls are still seen; parameters
// are sent with their values, or names only unless mask_mode is off, and the recent deep-link URIs are kept to tag Uri parsing (parsed) and
// WebView loads that reuse the deep-link host/path or one of its parameter values (webview-redirect). The operator fires links with adb
// shell am start -W -a android.intent.action.VIEW -d <uri>. Nothing is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 20);
  const RECENT_LIMIT = Number(P.recent_limit || 16);
  const BT = Number(P.backtrace_frames || 6);
  const URL_RX = /^([a-z][a-z0-9+.-]*):(?:\/\/([^\/?#]*))?([^?#]*)(?:\?([^#]*))?/i;
  const recent = [];           // { uri, key (scheme://host/path), values (param values of 4+ chars), t }
  const seenIntent = {};       // activity hash + uri → Date.now()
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
  function parts(uri) {
    const m = URL_RX.exec(uri);
    if (!m) return null;
    const names = [], values = [];
    (m[4] || "").split("&").forEach(function (pair) {
      if (!pair) return;
      const eq = pair.indexOf("=");
      const name = eq < 0 ? pair : pair.substring(0, eq);
      const value = eq < 0 ? "" : pair.substring(eq + 1);
      if (name) names.push(name);
      if (value.length >= 4) values.push(value);
    });
    return { scheme: m[1].toLowerCase(), host: m[2] || "", path: m[3] || "", names: names, values: values, rest: (m[4] || "") + uri.slice(m[0].length), key: m[1].toLowerCase() + "://" + (m[2] || "") + (m[3] || "") };
  }
  function remember(uri, p) {
    for (let i = 0; i < recent.length; i++) { if (recent[i].uri === uri) { recent[i].t = Date.now(); return; } }
    recent.push({ uri: uri, key: p.key, values: p.values, t: Date.now() });
    if (recent.length > RECENT_LIMIT) recent.shift();
  }
  function matchRecent(text) {
    if (!text) return null;
    for (let i = recent.length - 1; i >= 0; i--) {
      const r = recent[i];
      if (text === r.uri || (r.key.length > 8 && text.indexOf(r.key) >= 0)) return r;
      for (let j = 0; j < r.values.length; j++) { if (text.indexOf(r.values[j]) >= 0) return r; }
    }
    return null;
  }
  function deeplink(api, activity, intent) {
    let uri = null;
    try { const data = intent == null ? null : intent.getData(); uri = data == null ? null : String(data.toString()); } catch (e) { uri = null; }
    if (!uri) return;
    const p = parts(uri);
    if (!p) return;
    const key = activity + "|" + uri;
    const last = seenIntent[key];
    if (last !== undefined && Date.now() - last < 5000) return;
    seenIntent[key] = Date.now();
    remember(uri, p);
    if (!xr.ratelimit("deeplink", RATE)) return;
    let action = "";
    try { action = xr.str(intent.getAction()); } catch (e) { action = ""; }
    const args = [activity, "action=" + action, "scheme=" + p.scheme, "host=" + xr.maskLike(p.host), "path=" + xr.maskLike(xr.trunc(p.path, 80))]
      .concat(xr.mask === "off" ? xr.argList("params=", p.rest.split("&").map(function (v) { return xr.trunc(v, 160); }), "&") : ["params=" + p.names.join(",")]);
    xr.evidence(api, args, { tags: ["deeplink"], test: "MASTG-TEST-0394", items: ["PLATFORM-01"], backtrace: xr.bt(undefined, BT) });
  }
  function activityName(activity) {
    try { return String(activity.getClass().getName()); } catch (e) { return "?"; }
  }
  function parsed(api, self, detail) {
    let text = null;
    try { text = String(self.toString()); } catch (e) { return; }
    const r = matchRecent(text);
    if (!r || text !== r.uri) return;
    if (!xr.ratelimit("parsed", RATE)) return;
    xr.evidence(api, [xr.maskLike(xr.trunc(r.key, 120)), detail], { tags: ["parsed"], test: "MASTG-TEST-0394", items: ["PLATFORM-01"] });
  }

  Java.perform(function () {
    const Instrumentation = xr.javaUse("android.app.Instrumentation");
    if (!Instrumentation) { xr.progress("unsupported", { detail: "android.app.Instrumentation 클래스 미발견" }); return; }
    javaHook(Instrumentation, "callActivityOnCreate", function (args) {
      let intent = null;
      try { intent = args[0].getIntent(); } catch (e) { intent = null; }
      deeplink("android.app.Activity.onCreate", activityName(args[0]), intent);
    });
    javaHook(Instrumentation, "callActivityOnNewIntent", function (args) {
      deeplink("android.app.Activity.onNewIntent", activityName(args[0]), args[1]);
    });
    const Activity = xr.javaUse("android.app.Activity");
    javaHook(Activity, "getIntent", function (args, ret, self) {
      deeplink("android.app.Activity.getIntent", activityName(self), ret);
    });
    const NavController = xr.javaUse("androidx.navigation.NavController");
    if (NavController) {
      javaHook(NavController, "handleDeepLink", function (args) {
        if (args.length === 1) deeplink("androidx.navigation.NavController.handleDeepLink", "NavController", args[0]);
      });
    }

    // Uri parsing: concrete methods live on android.net.Uri, abstract ones on its private subclasses
    const Uri = xr.javaUse("android.net.Uri");
    ["getQueryParameter", "getQueryParameterNames", "getLastPathSegment", "getBooleanQueryParameter", "getQueryParameters"].forEach(function (m) {
      if (!Uri || typeof Uri[m] === "undefined") return;
      javaHook(Uri, m, function (args, ret, self) { parsed("android.net.Uri." + m, self, args.length ? "param=" + xr.str(args[0]) : "all"); });
    });
    ["android.net.Uri$StringUri", "android.net.Uri$HierarchicalUri", "android.net.Uri$OpaqueUri"].forEach(function (name) {
      const cls = xr.javaUse(name);
      if (!cls) return;
      const declared = declaredNames(cls);
      ["getHost", "getScheme", "getPath", "getPathSegments", "getAuthority"].forEach(function (m) {
        if (!declared[m]) return;
        javaHook(cls, m, function (args, ret, self) { parsed("android.net.Uri." + m, self, ""); });
      });
    });

    const WebView = xr.javaUse("android.webkit.WebView");
    if (WebView) {
      javaHook(WebView, "loadUrl", function (args) {
        const url = args.length ? xr.str(args[0]) : "";
        const r = matchRecent(xr.redact(url));     // 상관 판단은 표시 방식(mask)과 무관하게 같은 문자열로
        if (!r) return;
        const p = parts(url);
        const shown = xr.mask === "off" ? xr.trunc(url, 160) : p ? p.scheme + "://" + xr.maskLike(p.host) + xr.maskLike(xr.trunc(p.path, 60)) : xr.maskLike(xr.trunc(url, 80));
        xr.evidence("android.webkit.WebView.loadUrl", [shown, "source=" + xr.maskLike(xr.trunc(r.key, 80))],
          { tags: ["deeplink", "webview-redirect"], test: "MASTG-TEST-0394", items: ["PLATFORM-01"], backtrace: xr.bt(undefined, BT) });
      });
    }
    xr.require(["android.app.Instrumentation.callActivityOnCreate", "android.app.Instrumentation.callActivityOnNewIntent", "android.app.Activity.getIntent",
      "android.net.Uri.getQueryParameter", "android.webkit.WebView.loadUrl"]);
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
