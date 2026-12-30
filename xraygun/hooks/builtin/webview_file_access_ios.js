// @xraygun name: webview_file_access_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: PLATFORM-09, PLATFORM-10
// @xraygun tests: MASTG-TEST-0336, MASTG-TEST-0335, MASTG-TEST-0333, MASTG-TEST-0332, MASTG-TEST-0331
// @xraygun autorun: true
// @xraygun priority: 54
// @xraygun bridges: objc
// @xraygun params: {"rate": 10, "deeplink_window_ms": 30000, "rescan_seconds": [3, 15], "backtrace_frames": 6}
// @xraygun description: WKWebView 파일 출처 정책 완화(_setAllowFileAccessFromFileURLs·_setAllowUniversalAccessFromFileURLs)·JavaScript 활성·loadFileURL 읽기 범위·file:// 로드·딥링크 유래 URL 로드·UIWebView 사용 관측
// @xraygun version: 1
//
// MASTG-TEST-0336 (runtime setting of relaxed WebView file origin policies, MASTG-DEMO-0099) for PLATFORM-09 and URL-loading evidence for
// PLATFORM-10 (MASTG-TEST-0333 overly broad read access, MASTG-TEST-0332 attacker-controlled URI, MASTG-TEST-0331 deprecated UIWebView).
// The private file-origin setters are also what KVC setValue:forKey: reaches, so both forms are covered. loadFileURL read-access scopes
// that cover the data container root, Documents, Library, Caches or tmp are tagged broad-read-access. A load whose URL matches a URL
// (or one of its query values) received through a deep-link handler within deeplink_window_ms is tagged deeplink-derived. UIWebView
// allows universal access from file URLs by default, so its file:// loads are tagged universal-relaxed. URLs are reported as they
// are; unless mask_mode is off they keep scheme, host and path (masked) and only the query parameter names. Nothing is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 10);
  const DL_WINDOW = Number(P.deeplink_window_ms || 30000);
  const RESCAN = (Array.isArray(P.rescan_seconds) ? P.rescan_seconds : [3, 15]).map(Number).filter(function (s) { return s > 0; });
  const BT = Number(P.backtrace_frames || 6);
  const JS_TID = Process.getCurrentThreadId();
  const deeplinks = [];       // { t, url, values[] } 최근 수신 딥링크
  const handlerImps = {};
  let hooked = 0, failed = 0;

  if (!ObjC.available) { xr.progress("unsupported", { detail: "ObjC 런타임 없음" }); return; }

  // ---------------------------------------------------------------- 공통 헬퍼 (훅 본문 예외 차단, 스크립트 스레드 호출 제외)
  function guard(label, fn) {
    return function () {
      if (this && this.threadId === JS_TID) return undefined;
      try { return fn.apply(this, arguments); } catch (e) { if (xr.ratelimit("cb_error", 1)) xr.log("warn", label + " 콜백 오류: " + e); }
      return undefined;
    };
  }
  function listener(label, callbacks) {
    const out = {};
    if (callbacks.onEnter) out.onEnter = guard(label, callbacks.onEnter);
    if (callbacks.onLeave) out.onLeave = guard(label, callbacks.onLeave);
    return out;
  }
  const attachedImps = {};
  function objcAttach(cls, sel, callbacks) {
    let klass = null;
    try { klass = ObjC.classes[cls]; } catch (e) { klass = null; }
    if (!klass) return false;
    let method = null;
    try { method = klass[sel]; } catch (e) { method = null; }
    if (!method) return false;
    try {
      const imp = method.implementation;
      const key = imp.toString() + "|" + sel;
      if (attachedImps[key]) { xr.applied(cls, sel); return true; }
      xr.attach(imp, listener(cls + " " + sel, callbacks));
      attachedImps[key] = true;
      hooked++;
      xr.applied(cls, sel);
      return true;
    } catch (e) { failed++; xr.log("warn", cls + " " + sel + " 후킹 실패: " + e); return false; }
  }
  function report() {
    if (hooked === 0) xr.progress("unsupported", { detail: "WebKit·UIWebView 미로드" });
    else xr.progress("hooked", { hooked: hooked, failed: failed });
  }
  function urlString(p) {
    if (!p || p.isNull()) return null;
    try { const u = new ObjC.Object(p); return u.respondsToSelector_(ObjC.selector("absoluteString")) ? u.absoluteString().toString() : u.toString(); } catch (e) { return null; }
  }
  function requestUrl(p) {
    if (!p || p.isNull()) return null;
    try { const u = new ObjC.Object(p).URL(); return u === null ? null : u.absoluteString().toString(); } catch (e) { return null; }
  }
  function maskUrl(url) {
    const s = String(url || "");
    if (xr.mask === "off") return xr.trunc(s, 160);
    const q = s.indexOf("?");
    const base = (q >= 0 ? s.slice(0, q) : s).split("#")[0];
    // 마스킹 사용 시 경로의 24자 이상 토큰형 구간(재설정·인증 링크의 토큰)은 길이만 남긴다
    const path = base.replace(/[A-Za-z0-9_~.%-]{24,}/g, function (seg) { return /^[a-z0-9.-]+$/.test(seg) && seg.indexOf(".") > 0 ? seg : "<masked:" + seg.length + ">"; });
    let shown = xr.maskLike(xr.trunc(path, 160));
    if (q >= 0) {
      const names = s.slice(q + 1).split("#")[0].split("&").map(function (kv) { return kv.split("=")[0]; }).filter(function (k) { return k.length > 0; });
      shown += "?" + names.slice(0, 12).map(function (k) { return xr.maskLike(xr.trunc(k, 40)) + "=*"; }).join("&");
    }
    return shown;
  }
  function homeDir() {
    try { return String(Process.getHomeDir() || "").replace(/^[/]private(?=[/]var[/])/, "").replace(/[/]+$/, ""); } catch (e) { return ""; }
  }
  const HOME = homeDir();
  function filePath(url) { return String(url || "").replace(/^file:[/][/]/i, "").replace(/^[/]private(?=[/]var[/])/, "").replace(/[/]+$/, ""); }
  function broadScope(readUrl) {
    // 읽기 허용 범위가 데이터 컨테이너 루트·Documents·Library·Caches·tmp 또는 그 상위면 과도한 범위
    const p = decodeSafe(filePath(readUrl));
    if (p === "" || p === "/") return true;
    if (HOME.length <= 1) return false;
    if (HOME.indexOf(p + "/") === 0 || p === HOME) return true;
    return ["/Documents", "/Library", "/Library/Caches", "/Library/Application Support", "/tmp"].some(function (d) { return p === HOME + d; });
  }
  function decodeSafe(s) { try { return decodeURIComponent(s); } catch (e) { return s; } }
  function emit(api, args, tags, items, ctx, test) {
    if (!xr.ratelimit("webview", RATE)) return;
    xr.evidence(api, args, { tags: tags, items: items, test: test, backtrace: xr.bt(ctx, BT) });
  }

  // ---------------------------------------------------------------- 딥링크 유래 판단 (최근 수신 URL·질의 값)
  function rememberDeeplink(url) {
    if (!url) return;
    const values = [];
    const q = url.indexOf("?");
    if (q >= 0) url.slice(q + 1).split("&").forEach(function (kv) { const v = decodeSafe(kv.slice(kv.indexOf("=") + 1)); if (v.length >= 8) values.push(v); });
    deeplinks.push({ t: Date.now(), url: url, values: values });
    if (deeplinks.length > 8) deeplinks.shift();
  }
  function fromDeeplink(loaded) {
    const now = Date.now();
    const l = decodeSafe(String(loaded || ""));
    for (let i = deeplinks.length - 1; i >= 0; i--) {
      const d = deeplinks[i];
      if (now - d.t > DL_WINDOW) continue;
      if (l === d.url || d.url.indexOf(l) >= 0) return true;
      for (const v of d.values) { if (l.indexOf(v) >= 0) return true; }
    }
    return false;
  }
  const DL_HANDLERS = {
    "application:openURL:options:": function (args) { rememberDeeplink(urlString(args[3])); },
    "application:handleOpenURL:": function (args) { rememberDeeplink(urlString(args[3])); },
    "application:openURL:sourceApplication:annotation:": function (args) { rememberDeeplink(urlString(args[3])); },
    "scene:openURLContexts:": function (args) {
      if (args[3].isNull()) return;
      const arr = new ObjC.Object(args[3]).allObjects();
      const n = Math.min(Number(arr.count()), 4);
      for (let i = 0; i < n; i++) { const u = arr.objectAtIndex_(i).URL(); if (u !== null) rememberDeeplink(u.absoluteString().toString()); }
    },
    "application:continueUserActivity:restorationHandler:": function (args) {
      if (args[3].isNull()) return;
      const u = new ObjC.Object(args[3]).webpageURL();
      if (u !== null) rememberDeeplink(u.absoluteString().toString());
    },
    "scene:continueUserActivity:": function (args) {
      if (args[3].isNull()) return;
      const u = new ObjC.Object(args[3]).webpageURL();
      if (u !== null) rememberDeeplink(u.absoluteString().toString());
    }
  };
  let appDir = "";
  try { const main = Process.mainModule; appDir = main.path.slice(0, main.path.lastIndexOf("/") + 1); } catch (e) { appDir = ""; }
  function ownImp(name, sel) {
    const api = ObjC.api;
    const cls = api.objc_lookUpClass(Memory.allocUtf8String(name));
    if (cls.isNull()) return null;
    const s = ObjC.selector(sel);
    const m = api.class_getInstanceMethod(cls, s);
    if (m.isNull()) return null;
    const imp = api.method_getImplementation(m);
    const sup = api.class_getSuperclass(cls);
    if (!sup.isNull()) { const sm = api.class_getInstanceMethod(sup, s); if (!sm.isNull() && api.method_getImplementation(sm).equals(imp)) return null; }
    return imp;
  }
  function scanDeeplinkHandlers() {
    if (!appDir) return;
    const names = [];
    const map = new ModuleMap(function (m) { return m.path.indexOf(appDir) === 0; });
    ObjC.enumerateLoadedClasses({ ownedBy: map }, { onMatch: function (name) { names.push(name); }, onComplete: function () { } });
    names.forEach(function (cls) {
      Object.keys(DL_HANDLERS).forEach(function (sel) {
        let imp = null;
        try { imp = ownImp(cls, sel); } catch (e) { imp = null; }
        if (imp === null || handlerImps[imp.toString()]) return;
        handlerImps[imp.toString()] = true;
        try { xr.attach(imp, listener(cls + " " + sel, { onEnter: function (args) { DL_HANDLERS[sel](args); } })); hooked++; } catch (e) { failed++; }
      });
    });
  }

  // ---------------------------------------------------------------- WKWebView 설정 (파일 출처 정책·JavaScript)
  function boolSetter(cls, sel, tag, items, test) {
    objcAttach(cls, sel, {
      onEnter: function (args) {
        const on = (args[2].toInt32() & 0xff) !== 0;
        if (!on) { xr.log("debug", cls + " " + sel + " NO"); return; }
        emit("-[" + cls + " " + sel.slice(2) + "]", ["value=YES"], [tag], items, this.context, test);
      }
    });
  }
  boolSetter("WKPreferences", "- _setAllowFileAccessFromFileURLs:", "file-url-relaxed", ["PLATFORM-09"], "MASTG-TEST-0336");
  boolSetter("WKWebViewConfiguration", "- _setAllowUniversalAccessFromFileURLs:", "universal-relaxed", ["PLATFORM-09"], "MASTG-TEST-0336");
  boolSetter("WKPreferences", "- setJavaScriptEnabled:", "js-on", ["PLATFORM-09"], "MASTG-TEST-0336");
  boolSetter("WKWebpagePreferences", "- setAllowsContentJavaScript:", "js-on", ["PLATFORM-09"], "MASTG-TEST-0336");

  // ---------------------------------------------------------------- WKWebView 로드
  objcAttach("WKWebView", "- loadFileURL:allowingReadAccessToURL:", {
    onEnter: function (args) {
      const file = urlString(args[2]) || "?";
      const scope = urlString(args[3]) || "?";
      const tags = ["file-load"];
      if (broadScope(scope)) tags.push("broad-read-access");
      if (fromDeeplink(file)) tags.push("deeplink-derived");
      const shown = ["url=" + maskUrl(file), "readAccess=" + maskUrl(scope)];
      emit("-[WKWebView loadFileURL:allowingReadAccessToURL:]", shown, tags, ["PLATFORM-09"], this.context, "MASTG-TEST-0333");
    }
  });
  function loadEvent(api, url, base, ctx, uiWebView) {
    const target = url || base || "";
    const isFile = /^file:/i.test(target);
    const tags = [];
    if (uiWebView) tags.push("uiwebview");
    if (isFile) tags.push("file-load");
    if (isFile && uiWebView) tags.push("universal-relaxed");
    if (url && fromDeeplink(url)) tags.push("deeplink-derived");
    const items = isFile || uiWebView ? ["PLATFORM-09", "PLATFORM-10"] : ["PLATFORM-10"];
    const baseText = base ? maskUrl(base) : "nil";
    const shown = url ? ["url=" + maskUrl(url)] : ["baseURL=" + baseText];
    const test = uiWebView ? "MASTG-TEST-0331" : (tags.indexOf("deeplink-derived") >= 0 ? "MASTG-TEST-0332" : "MASTG-TEST-0336");
    emit(api, shown, tags, items, ctx, test);
  }
  objcAttach("WKWebView", "- loadRequest:", { onEnter: function (args) { loadEvent("-[WKWebView loadRequest:]", requestUrl(args[2]), null, this.context, false); } });
  objcAttach("WKWebView", "- loadHTMLString:baseURL:", { onEnter: function (args) { loadEvent("-[WKWebView loadHTMLString:baseURL:]", null, urlString(args[3]), this.context, false); } });
  objcAttach("WKWebView", "- loadData:MIMEType:characterEncodingName:baseURL:", {
    onEnter: function (args) { loadEvent("-[WKWebView loadData:MIMEType:characterEncodingName:baseURL:]", null, urlString(args[5]), this.context, false); }
  });
  objcAttach("WKWebViewConfiguration", "- setURLSchemeHandler:forURLScheme:", {
    onEnter: function (args) {
      let cls = "?";
      try { cls = args[2].isNull() ? "nil" : new ObjC.Object(args[2]).$className; } catch (e) { cls = "?"; }
      const shown = ["scheme=" + xr.trunc(urlString(args[3]) || "?", 40), "handler=" + cls];
      emit("-[WKWebViewConfiguration setURLSchemeHandler:forURLScheme:]", shown, [], ["PLATFORM-10"], this.context, "MASTG-TEST-0332");
    }
  });

  // ---------------------------------------------------------------- UIWebView (사용 중단 API, 파일 URL 범용 접근 기본 허용)
  objcAttach("UIWebView", "- loadRequest:", { onEnter: function (args) { loadEvent("-[UIWebView loadRequest:]", requestUrl(args[2]), null, this.context, true); } });
  objcAttach("UIWebView", "- loadHTMLString:baseURL:", { onEnter: function (args) { loadEvent("-[UIWebView loadHTMLString:baseURL:]", null, urlString(args[3]), this.context, true); } });
  objcAttach("UIWebView", "- loadData:MIMEType:textEncodingName:baseURL:", {
    onEnter: function (args) { loadEvent("-[UIWebView loadData:MIMEType:textEncodingName:baseURL:]", null, urlString(args[5]), this.context, true); }
  });

  if (ObjC.classes.WKWebView) xr.require(["WKWebView - loadRequest:", "WKWebView - loadFileURL:allowingReadAccessToURL:"]);
  xr.watchClasses(["WKWebView"]);
  if (xr.stage === "early") { try { scanDeeplinkHandlers(); } catch (e) { xr.log("warn", "딥링크 처리기 검사 실패: " + e); } }
  else setTimeout(guard("scan", scanDeeplinkHandlers), 300);
  RESCAN.forEach(function (sec) { setTimeout(guard("rescan", function () { const before = hooked; scanDeeplinkHandlers(); if (hooked !== before) report(); }), sec * 1000); });
  report();
})();
