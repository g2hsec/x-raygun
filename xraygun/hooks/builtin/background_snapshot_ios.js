// @xraygun name: background_snapshot_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: PLATFORM-14
// @xraygun tests: MASTG-TEST-0290
// @xraygun autorun: true
// @xraygun priority: 62
// @xraygun bridges: objc
// @xraygun params: {"rate": 10, "inspect_delay_ms": 300, "rescan_seconds": [3, 15], "backtrace_frames": 4}
// @xraygun description: 앱·씬 델리게이트 백그라운드 전환(applicationDidEnterBackground·sceneDidEnterBackground 등) 전후 창 계층 비교로 커버 뷰 추가·루트 뷰 숨김 관측, 스크린샷·화면 녹화 알림 관찰자 등록과 isCaptured 확인 기록
// @xraygun version: 1
//
// Evidence for PLATFORM-14 (MASTG-TEST-0290 checks the SplashBoard snapshot files; this script shows whether the app hides its content
// when it moves to the background). The window hierarchy of the app is compared right before and right after each background or
// resign-active delegate call (main thread, synchronous covers) and once more inspect_delay_ms later on the main queue (asynchronous
// covers): added windows or subviews are cover-added (class names recorded), a hidden or transparent root view is root-hidden.
// Observers registered by the app for the screenshot and screen-capture notifications and isCaptured reads are recorded too. Whether
// the stored snapshot really hides sensitive content stays the filesystem check. Nothing is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 10);
  const DELAY = Number(P.inspect_delay_ms === undefined ? 300 : P.inspect_delay_ms);
  const RESCAN = (Array.isArray(P.rescan_seconds) ? P.rescan_seconds : [3, 15]).map(Number).filter(function (s) { return s > 0; });
  const BT = Number(P.backtrace_frames || 4);
  const DELEGATE_SELECTORS = ["applicationDidEnterBackground:", "applicationWillResignActive:", "sceneDidEnterBackground:", "sceneWillResignActive:"];
  const NOTIFICATIONS = { UIApplicationUserDidTakeScreenshotNotification: "screenshot-observer", UIScreenCapturedDidChangeNotification: "capture-check",
    UIApplicationDidEnterBackgroundNotification: "background", UIApplicationWillResignActiveNotification: "background", UISceneDidEnterBackgroundNotification: "background",
    UISceneWillDeactivateNotification: "background" };
  const JS_TID = Process.getCurrentThreadId();
  const handlerImps = {};
  const moduleCache = {};
  let hooked = 0, failed = 0;

  if (!ObjC.available) { xr.progress("unsupported", { detail: "ObjC 런타임 없음" }); return; }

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
      if (attachedImps[key]) return true;
      Interceptor.attach(imp, listener(cls + " " + sel, callbacks));
      attachedImps[key] = true;
      hooked++;
      return true;
    } catch (e) { failed++; xr.log("warn", cls + " " + sel + " 후킹 실패: " + e); return false; }
  }
  function report() {
    if (hooked === 0) xr.progress("unsupported", { detail: "UIKit 미로드 → 백그라운드 전환 관측 불가" });
    else xr.progress("hooked", { hooked: hooked, failed: failed });
  }
  let appDir = "";
  try { const main = Process.mainModule; appDir = main.path.slice(0, main.path.lastIndexOf("/") + 1); } catch (e) { appDir = ""; }
  function fromApp(addr) {
    if (!addr || !appDir) return false;
    const k = addr.toString();
    if (moduleCache[k] !== undefined) return moduleCache[k];
    let ok = false;
    try { const m = Process.findModuleByAddress(addr); ok = m !== null && m.path.indexOf(appDir) === 0; } catch (e) { ok = false; }
    if (Object.keys(moduleCache).length < 4096) moduleCache[k] = ok;
    return ok;
  }
  function emit(api, args, tags, ctx) {
    if (!xr.ratelimit("snapshot", RATE)) return;
    xr.evidence(api, args, { tags: tags, test: "MASTG-TEST-0290", items: ["PLATFORM-14"], backtrace: ctx ? xr.bt(ctx, BT) : [] });
  }

  // ---------------------------------------------------------------- 창 계층 스냅숏 (주 스레드에서만 호출)
  function captureUi() {
    const state = { windows: {}, rootHidden: false };
    const app = ObjC.classes.UIApplication.sharedApplication();
    if (app === null) return state;
    const wins = app.windows();
    const n = Math.min(Number(wins.count()), 8);
    for (let i = 0; i < n; i++) {
      const w = wins.objectAtIndex_(i);
      const subs = [];
      const sv = w.subviews();
      const sn = Math.min(Number(sv.count()), 32);
      for (let j = 0; j < sn; j++) { const v = sv.objectAtIndex_(j); subs.push([v.handle.toString(), v.$className, !!v.isHidden()]); }
      let root = null;
      try { const vc = w.rootViewController(); root = vc === null ? null : vc.view(); } catch (e) { root = null; }
      const rootHidden = root !== null && (!!root.isHidden() || Number(root.alpha()) < 0.05);
      if (rootHidden && !w.isHidden()) state.rootHidden = true;
      state.windows[w.handle.toString()] = { cls: w.$className, hidden: !!w.isHidden(), subs: subs, rootHidden: rootHidden };
    }
    return state;
  }
  function diffUi(before, after) {
    const added = [];
    Object.keys(after.windows).forEach(function (h) {
      const a = after.windows[h];
      const b = before.windows[h];
      if (b === undefined) { if (!a.hidden) added.push("window:" + a.cls); return; }
      const known = {};
      b.subs.forEach(function (s) { known[s[0]] = s[2]; });
      a.subs.forEach(function (s) { if ((known[s[0]] === undefined || known[s[0]] === true) && !s[2]) added.push(s[1]); });
    });
    return { added: added, rootHidden: after.rootHidden && !before.rootHidden };
  }
  function transition(api, before, after, ctx, phase) {
    const d = diffUi(before, after);
    const tags = ["background"];
    if (d.added.length > 0) tags.push("cover-added");
    if (d.rootHidden) tags.push("root-hidden");
    if (phase === "delayed" && tags.length === 1) return;
    const shown = ["phase=" + phase, "cover=" + (d.added.length > 0 ? xr.trunc(d.added.slice(0, 4).join(","), 120) : "none"), "rootHidden=" + d.rootHidden];
    emit(api, shown, tags, ctx);
  }

  // ---------------------------------------------------------------- 앱·씬 델리게이트 전환 처리기 (자체 구현만)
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
  function scanDelegates() {
    if (!appDir) return;
    const before = hooked;
    const names = [];
    const map = new ModuleMap(function (m) { return m.path.indexOf(appDir) === 0; });
    ObjC.enumerateLoadedClasses({ ownedBy: map }, { onMatch: function (name) { names.push(name); }, onComplete: function () { } });
    names.forEach(function (cls) {
      DELEGATE_SELECTORS.forEach(function (sel) {
        let imp = null;
        try { imp = ownImp(cls, sel); } catch (e) { imp = null; }
        if (imp === null || handlerImps[imp.toString()]) return;
        handlerImps[imp.toString()] = true;
        const api = "-[" + cls + " " + sel + "]";
        try {
          Interceptor.attach(imp, listener(api, {
            onEnter: function () { this.before = captureUi(); },
            onLeave: function () {
              const before = this.before;
              transition(api, before, captureUi(), this.context, "sync");
              if (DELAY > 0) setTimeout(guard("delayed_inspect", function () {
                ObjC.schedule(ObjC.mainQueue, guard("delayed_main", function () { transition(api, before, captureUi(), null, "delayed"); }));
              }), DELAY);
            }
          }));
          hooked++;
        } catch (e) { failed++; xr.log("warn", api + " 후킹 실패: " + e); }
      });
    });
    if (hooked !== before) report();
  }

  // ---------------------------------------------------------------- 스크린샷·화면 녹화 알림 관찰자, isCaptured 확인
  function observer(api, namePtr, ctx, retAddr) {
    if (!fromApp(retAddr) || namePtr.isNull()) return;
    let name = "";
    try { name = new ObjC.Object(namePtr).toString(); } catch (e) { return; }
    const tag = NOTIFICATIONS[name];
    if (tag === undefined || !xr.once("observer:" + name + ":" + retAddr.toString())) return;
    const tags = [tag];
    emit(api, ["name=" + name], tags, ctx);
  }
  objcAttach("NSNotificationCenter", "- addObserver:selector:name:object:", { onEnter: function (args) { observer("-[NSNotificationCenter addObserver:selector:name:object:]", args[4], this.context, this.returnAddress); } });
  objcAttach("NSNotificationCenter", "- addObserverForName:object:queue:usingBlock:", { onEnter: function (args) { observer("-[NSNotificationCenter addObserverForName:object:queue:usingBlock:]", args[2], this.context, this.returnAddress); } });
  objcAttach("UIScreen", "- isCaptured", {
    onLeave: function (retval) {
      if (!fromApp(this.returnAddress) || !xr.once("captured:" + this.returnAddress.toString())) return;
      emit("-[UIScreen isCaptured]", ["value=" + ((retval.toInt32() & 0xff) !== 0)], ["capture-check"], this.context);
    }
  });
  objcAttach("UIApplication", "- ignoreSnapshotOnNextApplicationLaunch", {
    onEnter: function () { emit("-[UIApplication ignoreSnapshotOnNextApplicationLaunch]", ["next launch snapshot ignored"], ["background"], this.context); }
  });

  if (xr.stage === "early") { try { scanDelegates(); } catch (e) { xr.log("warn", "델리게이트 검사 실패: " + e); } }
  else setTimeout(guard("scan", scanDelegates), 300);
  RESCAN.forEach(function (sec) { setTimeout(guard("rescan", scanDelegates), sec * 1000); });
  setTimeout(guard("handlers", function () { if (Object.keys(handlerImps).length === 0) xr.log("info", "백그라운드 전환 델리게이트 구현 미발견 → SwiftUI scenePhase 처리는 후킹 범위 밖"); }), 1000);
  report();
})();
