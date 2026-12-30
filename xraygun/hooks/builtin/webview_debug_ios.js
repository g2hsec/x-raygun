// @xraygun name: webview_debug_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: RESILIENCE-16
// @xraygun autorun: true
// @xraygun priority: 58
// @xraygun bridges: objc
// @xraygun params: {"rate": 5, "snapshot_delay_ms": 3000, "backtrace_frames": 6}
// @xraygun description: WKWebView·JSContext setInspectable:YES(iOS 16.4 이상)·WKPreferences 개발자 확장 활성 호출과 기존 WKWebView 인스턴스의 isInspectable 상태 관측, 개발 서명(get-task-allow) 빌드 구분
// @xraygun version: 1
//
// RESILIENCE-16 runtime confirmation for iOS (MASTG-TECH-0139 Safari Web Inspector; iOS has no dynamic MASTG test for it). setInspectable:
// YES in a build without the get-task-allow entitlement is tagged debug-enabled; in a development-signed build it stays untagged (review,
// release branch to be checked). Below iOS 16.4 the API does not exist: the script reports unsupported once and the row stays in review.
// With snapshot_delay_ms > 0 the WKWebView instances alive after that delay are read on the main queue (attach mode, setter missed).
// Nothing is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 5);
  const SNAPSHOT_MS = Number(P.snapshot_delay_ms === undefined ? 3000 : P.snapshot_delay_ms);
  const BT = Number(P.backtrace_frames || 6);
  const JS_TID = Process.getCurrentThreadId();
  let hooked = 0, failed = 0;

  if (!ObjC.available) { xr.progress("unsupported", { detail: "ObjC 런타임 없음" }); return; }

  function guard(label, fn) {
    return function () {
      if (this && this.threadId === JS_TID) return undefined;
      try { return fn.apply(this, arguments); } catch (e) { if (xr.ratelimit("cb_error", 1)) xr.log("warn", label + " 콜백 오류: " + e); }
      return undefined;
    };
  }
  function exportOf(mod, name) {
    let p = null;
    try { const m = mod ? Process.findModuleByName(mod) : null; p = m ? m.findExportByName(name) : null; } catch (e) { p = null; }
    if (!p) { try { p = Module.findGlobalExportByName(name); } catch (e) { p = null; } }
    return p;
  }
  function withPool(fn) {
    let pool = null;
    try { pool = ObjC.classes.NSAutoreleasePool.alloc().init(); } catch (e) { pool = null; }
    try { return fn(); } finally { if (pool !== null) { try { pool.release(); } catch (e) { /* 풀 해제 실패 무시 */ } } }
  }
  const ENTITLEMENT = "get" + "-task-allow";
  function developmentBuild() {
    // get-task-allow entitlement (개발 서명) 여부: true | false | null(확인 불가)
    const create = exportOf("Security", "SecTaskCreateFromSelf");
    const copy = exportOf("Security", "SecTaskCopyValueForEntitlement");
    const release = exportOf("CoreFoundation", "CFRelease");
    if (!create || !copy) return null;
    return withPool(function () {
      const task = new NativeFunction(create, "pointer", ["pointer"])(NULL);
      if (task.isNull()) return null;
      try {
        const key = ObjC.classes.NSString.stringWithUTF8String_(Memory.allocUtf8String(ENTITLEMENT));
        const v = new NativeFunction(copy, "pointer", ["pointer", "pointer", "pointer"])(task, key.handle, NULL);
        if (v.isNull()) return false;
        const on = !!new ObjC.Object(v).boolValue();
        if (release) new NativeFunction(release, "void", ["pointer"])(v);
        return on;
      } finally { if (release) new NativeFunction(release, "void", ["pointer"])(task); }
    });
  }
  let devBuild = null;
  try { devBuild = developmentBuild(); } catch (e) { devBuild = null; }
  function debugEvent(api, args, ctx) {
    if (!xr.ratelimit("debug", RATE)) return;
    const signing = "getTaskAllow=" + (devBuild === null ? "unknown" : devBuild);
    const tags = devBuild === true ? [] : ["debug-enabled"];
    xr.evidence(api, args.concat([signing]), { tags: tags, items: ["RESILIENCE-16"], backtrace: ctx ? xr.bt(ctx, BT) : [] });
  }
  function setter(cls, sel) {
    // 프리루드 xr.objcHook: 호출 뒤 관측 (a[2] = BOOL)
    const l = xr.objcHook(cls, sel, function (a, ret, ctx) {
      if (ctx.threadId === JS_TID) return;
      const on = (a[2].toInt32() & 0xff) !== 0;
      if (!on) { xr.log("info", cls + " " + sel.slice(2) + " NO"); return; }
      debugEvent("-[" + cls + " " + sel.slice(2) + "]", ["value=YES"], ctx.context);
    });
    if (l) hooked++;
    return l !== null;
  }

  const inspectable = !!(ObjC.classes.WKWebView && ObjC.classes.WKWebView["- setInspectable:"]);
  setter("WKWebView", "- setInspectable:");
  setter("JSContext", "- setInspectable:");
  setter("WKPreferences", "- _setDeveloperExtrasEnabled:");

  if (!inspectable) {
    if (ObjC.classes.WKWebView) {
      xr.evidence("WKWebView.inspectable", ["iOS 16.4 미만 → setInspectable API 없음"], { tags: ["unsupported"], items: ["RESILIENCE-16"] });
    }
  } else if (SNAPSHOT_MS > 0) {
    // attach 모드에서 놓친 설정: 살아 있는 WKWebView 인스턴스의 isInspectable 을 주 큐에서 읽는다
    setTimeout(guard("snapshot", function () {
      ObjC.schedule(ObjC.mainQueue, guard("snapshot_main", function () {
        let total = 0, on = 0;
        ObjC.choose(ObjC.classes.WKWebView, {
          onMatch: function (w) { total++; try { if (w.isInspectable()) on++; } catch (e) { /* 읽기 실패 */ } return total >= 64 ? "stop" : undefined; },
          onComplete: function () { }
        });
        xr.log("info", "WKWebView 인스턴스 " + total + "개 중 inspectable " + on + "개");
        if (on > 0) debugEvent("WKWebView.isInspectable (인스턴스 확인)", ["instances=" + total, "inspectable=" + on], null);
      }));
    }), SNAPSHOT_MS);
  }

  if (inspectable) xr.require(["WKWebView - setInspectable:"]);
  xr.watchClasses(["WKWebView", "JSContext"]);
  if (ObjC.classes.WKWebView && !inspectable && hooked <= 1) xr.progress("unsupported", { detail: "iOS 16.4 미만 → WKWebView inspectable API 없음 (Web Inspector 는 개발 서명 빌드만 허용)" });
  else if (hooked === 0) xr.progress("unsupported", { detail: "WebKit·JavaScriptCore 미로드" });
  else xr.progress("hooked", { hooked: hooked, failed: failed });
})();
