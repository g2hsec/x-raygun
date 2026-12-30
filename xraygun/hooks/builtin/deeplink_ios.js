// @xraygun name: deeplink_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: PLATFORM-02
// @xraygun tests: MASTG-TEST-0370, MASTG-TEST-0371, MASTG-TEST-0395
// @xraygun autorun: true
// @xraygun priority: 50
// @xraygun bridges: objc
// @xraygun params: {"rate": 10, "parse_window_ms": 5000, "rescan_seconds": [3, 15], "backtrace_frames": 6}
// @xraygun description: 앱 델리게이트·씬 델리게이트의 URL 스킴·Universal Link 수신(openURL·continueUserActivity·willConnectToSession·launchOptions)과 UIApplication·UIScene openURL 외부 호출, 수신 URL 의 NSURLComponents 해석 관측
// @xraygun version: 1
//
// PLATFORM-02 runtime evidence (MASTG-TECH-0176 monitoring universal link handlers; static MASTG-TEST-0370/0371 custom URL scheme input
// and source validation, MASTG-TEST-0395 universal link input validation). Handlers implemented by the app's own classes are found by
// scanning its loaded classes; cold-start URLs arriving through launchOptions or scene connection options are covered as well. URLs
// are reported as they are; unless mask_mode is off they keep scheme, host and path (masked) and only the query parameter names; the source
// application is recorded when iOS provides it. NSURLComponents created from a received URL within parse_window_ms count as parsing
// evidence. SwiftUI onOpenURL closures are not ObjC-visible (expected false negative). Nothing is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 10);
  const PARSE_WINDOW = Number(P.parse_window_ms || 5000);
  const RESCAN = (Array.isArray(P.rescan_seconds) ? P.rescan_seconds : [3, 15]).map(Number).filter(function (s) { return s > 0; });
  const BT = Number(P.backtrace_frames || 6);
  const JS_TID = Process.getCurrentThreadId();
  const recentUrls = {};     // NSURL handle → { t, shown, key }
  const components = {};     // NSURLComponents handle → { shown, key }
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
    if (hooked === 0) xr.progress("unsupported", { detail: "UIKit URL 처리 API 미발견" });
    else xr.progress("hooked", { hooked: hooked, failed: failed });
  }
  function maskUrl(url) { return xr.mask === "off" ? xr.trunc(String(url || ""), 160) : redactUrl(url); }
  function redactUrl(url) {
    // 가린 형태의 URL: 마스킹 사용 시의 표시, 그리고 표시 방식과 무관한 중복 제거 키
    const s = String(url || "");
    const q = s.indexOf("?");
    const base = (q >= 0 ? s.slice(0, q) : s).split("#")[0];
    // 경로의 24자 이상 토큰형 구간(재설정·인증 링크의 토큰)은 길이만 남긴다
    const path = base.replace(/[A-Za-z0-9_~.%-]{24,}/g, function (seg) { return /^[a-z0-9.-]+$/.test(seg) && seg.indexOf(".") > 0 ? seg : "<masked:" + seg.length + ">"; });
    let shown = xr.redact(xr.trunc(path, 160));
    if (q >= 0) {
      const names = s.slice(q + 1).split("#")[0].split("&").map(function (kv) { return kv.split("=")[0]; }).filter(function (k) { return k.length > 0; });
      shown += "?" + names.slice(0, 12).map(function (k) { return xr.redact(xr.trunc(k, 40)) + "=*"; }).join("&");
    }
    return shown;
  }
  function urlText(urlObj) {
    try { return urlObj === null ? null : urlObj.absoluteString().toString(); } catch (e) { return null; }
  }
  function remember(urlObj, shown, key) {
    const keys = Object.keys(recentUrls);
    if (keys.length > 16) delete recentUrls[keys[0]];
    recentUrls[urlObj.handle.toString()] = { t: Date.now(), shown: shown, key: key };
  }
  function received(api, handlerClass, urlObj, source, ctx) {
    const text = urlText(urlObj);
    if (text === null) return;
    const shown = maskUrl(text);
    remember(urlObj, shown, redactUrl(text));
    const web = /^https?:/i.test(text);
    const tags = web ? ["universal-link"] : ["custom-scheme"];
    if (!xr.ratelimit("deeplink", RATE)) return;
    const args = ["handler=" + handlerClass, shown, "source=" + (source ? xr.maskLike(xr.trunc(source, 80)) : "-")];
    xr.evidence(api, args, { tags: tags, test: web ? "MASTG-TEST-0395" : "MASTG-TEST-0371", items: ["PLATFORM-02"], backtrace: xr.bt(ctx, BT) });
  }
  function activityUrl(api, handlerClass, activity, ctx) {
    if (activity === null) return;
    const type = activity.activityType() !== null ? activity.activityType().toString() : "";
    if (type !== "NSUserActivityTypeBrowsingWeb") { xr.log("debug", "NSUserActivity 수신: " + xr.trunc(type, 80)); return; }
    const u = activity.webpageURL();
    if (u !== null) received(api, handlerClass, u, null, ctx);
  }
  function setObjects(setObj, n) {
    const out = [];
    if (setObj === null) return out;
    const arr = setObj.allObjects();
    const count = Math.min(Number(arr.count()), n);
    for (let i = 0; i < count; i++) out.push(arr.objectAtIndex_(i));
    return out;
  }
  function optionValue(dictPtr, key) {
    if (!dictPtr || dictPtr.isNull()) return null;
    const v = new ObjC.Object(dictPtr).objectForKey_(key);
    return v === null ? null : v;
  }

  // ---------------------------------------------------------------- 앱 클래스의 URL 처리기 (자체 구현만)
  const HANDLERS = {
    "application:openURL:options:": function (cls, args, ctx) {
      const src = optionValue(args[4], "UIApplicationOpenURLOptionsSourceApplicationKey");
      received("-[" + cls + " application:openURL:options:]", cls, args[3].isNull() ? null : new ObjC.Object(args[3]), src === null ? null : src.toString(), ctx);
    },
    "application:handleOpenURL:": function (cls, args, ctx) {
      if (!args[3].isNull()) received("-[" + cls + " application:handleOpenURL:]", cls, new ObjC.Object(args[3]), null, ctx);
    },
    "application:openURL:sourceApplication:annotation:": function (cls, args, ctx) {
      if (!args[3].isNull()) received("-[" + cls + " application:openURL:sourceApplication:annotation:]", cls, new ObjC.Object(args[3]), args[4].isNull() ? null : new ObjC.Object(args[4]).toString(), ctx);
    },
    "scene:openURLContexts:": function (cls, args, ctx) {
      if (args[3].isNull()) return;
      setObjects(new ObjC.Object(args[3]), 4).forEach(function (c) {
        let src = null;
        try { const o = c.options(); src = o !== null && o.sourceApplication() !== null ? o.sourceApplication().toString() : null; } catch (e) { src = null; }
        received("-[" + cls + " scene:openURLContexts:]", cls, c.URL(), src, ctx);
      });
    },
    "application:continueUserActivity:restorationHandler:": function (cls, args, ctx) {
      if (!args[3].isNull()) activityUrl("-[" + cls + " application:continueUserActivity:restorationHandler:]", cls, new ObjC.Object(args[3]), ctx);
    },
    "scene:continueUserActivity:": function (cls, args, ctx) {
      if (!args[3].isNull()) activityUrl("-[" + cls + " scene:continueUserActivity:]", cls, new ObjC.Object(args[3]), ctx);
    },
    "scene:willConnectToSession:options:": function (cls, args, ctx) {
      // 콜드 스타트: 연결 옵션의 URLContexts·userActivities
      if (args[4].isNull()) return;
      const opts = new ObjC.Object(args[4]);
      setObjects(opts.URLContexts(), 4).forEach(function (c) { received("-[" + cls + " scene:willConnectToSession:options:]", cls, c.URL(), null, ctx); });
      setObjects(opts.userActivities(), 4).forEach(function (a) { activityUrl("-[" + cls + " scene:willConnectToSession:options:]", cls, a, ctx); });
    },
    "application:didFinishLaunchingWithOptions:": function (cls, args, ctx) {
      const u = optionValue(args[3], "UIApplicationLaunchOptionsURLKey");
      const src = optionValue(args[3], "UIApplicationLaunchOptionsSourceApplicationKey");
      if (u !== null) received("-[" + cls + " application:didFinishLaunchingWithOptions:]", cls, u, src === null ? null : src.toString(), ctx);
      const ua = optionValue(args[3], "UIApplicationLaunchOptionsUserActivityDictionaryKey");
      if (ua !== null) { const a = ua.objectForKey_("UIApplicationLaunchOptionsUserActivityKey"); if (a !== null) activityUrl("-[" + cls + " application:didFinishLaunchingWithOptions:]", cls, a, ctx); }
    }
  };
  let appDir = "";
  try { const main = Process.mainModule; appDir = main.path.slice(0, main.path.lastIndexOf("/") + 1); } catch (e) { appDir = ""; }
  function appClassNames() {
    const names = [];
    if (!appDir) return names;
    const map = new ModuleMap(function (m) { return m.path.indexOf(appDir) === 0; });
    ObjC.enumerateLoadedClasses({ ownedBy: map }, { onMatch: function (name) { names.push(name); }, onComplete: function () { } });
    return names;
  }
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
  function scanHandlers() {
    const before = hooked;
    appClassNames().forEach(function (cls) {
      Object.keys(HANDLERS).forEach(function (sel) {
        let imp = null;
        try { imp = ownImp(cls, sel); } catch (e) { imp = null; }
        if (imp === null || handlerImps[imp.toString()]) return;
        handlerImps[imp.toString()] = sel;
        try {
          xr.attach(imp, listener(cls + " " + sel, { onEnter: function (args) { HANDLERS[sel](cls, args, this.context); } }));
          hooked++;
        } catch (e) { failed++; xr.log("warn", cls + " " + sel + " 후킹 실패: " + e); }
      });
    });
    if (hooked !== before) report();
    return hooked - before;
  }

  // ---------------------------------------------------------------- 외부로 여는 URL
  function outgoing(api, urlPtr, ctx) {
    if (urlPtr.isNull()) return;
    const text = urlText(new ObjC.Object(urlPtr));
    if (text === null || !xr.ratelimit("outgoing", RATE)) return;
    const args = [maskUrl(text)];
    xr.evidence(api, args, { tags: ["outgoing"], items: ["PLATFORM-02"], backtrace: xr.bt(ctx, BT) });
  }
  objcAttach("UIApplication", "- openURL:options:completionHandler:", { onEnter: function (args) { outgoing("-[UIApplication openURL:options:completionHandler:]", args[2], this.context); } });
  objcAttach("UIApplication", "- openURL:", { onEnter: function (args) { outgoing("-[UIApplication openURL:]", args[2], this.context); } });
  objcAttach("UIScene", "- openURL:options:completionHandler:", { onEnter: function (args) { outgoing("-[UIScene openURL:options:completionHandler:]", args[2], this.context); } });

  // ---------------------------------------------------------------- 수신 URL 해석 (NSURLComponents)
  ["+ componentsWithURL:resolvingAgainstBaseURL:", "- initWithURL:resolvingAgainstBaseURL:"].forEach(function (sel) {
    objcAttach("NSURLComponents", sel, {
      onEnter: function (args) {
        const r = recentUrls[args[2].toString()];
        this.from = r !== undefined && Date.now() - r.t <= PARSE_WINDOW ? r : null;
      },
      onLeave: function (retval) { if (this.from !== null && !retval.isNull()) components[retval.toString()] = this.from; }
    });
  });
  objcAttach("NSURLComponents", "- queryItems", {
    onEnter: function (args) {
      const from = components[args[0].toString()];
      if (from === undefined || !xr.once("parsed:" + from.key)) return;
      xr.evidence("-[NSURLComponents queryItems]", ["from=" + from.shown], { tags: ["parsed"], items: ["PLATFORM-02"], test: "MASTG-TEST-0370", backtrace: xr.bt(this.context, BT) });
    }
  });

  function declaresUrlTypes() {
    // 스킴을 선언한 앱인데 후킹할 처리기가 없으면 수신 URL 은 관측 밖이다
    try { const v = ObjC.classes.NSBundle.mainBundle().objectForInfoDictionaryKey_("CFBundleURLTypes"); return v !== null && v !== undefined && Number(v.count()) > 0; } catch (e) { return false; }
  }
  function initialScan() {
    scanHandlers();
    const n = Object.keys(handlerImps).length;
    if (n === 0 && declaresUrlTypes()) xr.gap("URL 처리기(SwiftUI onOpenURL 등)");
    if (n === 0) xr.log("info", "앱 클래스의 URL 처리기 미발견 → SwiftUI onOpenURL 사용 가능성 (후킹 범위 밖), Info.plist 선언과 대조");
    else xr.log("info", "URL·Universal Link 처리기 " + n + "개 후킹");
  }
  xr.require(["UIApplication - openURL:options:completionHandler:", "NSURLComponents - initWithURL:resolvingAgainstBaseURL:"]);
  // spawn(early) 단계는 앱이 멈춘 상태이므로 콜드 스타트 처리기를 놓치지 않게 즉시 검사한다
  if (xr.stage === "early") { try { initialScan(); } catch (e) { xr.log("warn", "처리기 검사 실패: " + e); } }
  else setTimeout(guard("scan", initialScan), 300);
  report();
  RESCAN.forEach(function (sec) { setTimeout(guard("rescan", scanHandlers), sec * 1000); });
})();
