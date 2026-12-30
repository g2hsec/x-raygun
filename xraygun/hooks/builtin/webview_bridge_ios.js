// @xraygun name: webview_bridge_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: PLATFORM-08
// @xraygun tests: MASTG-TEST-0376, MASTG-TEST-0377, MASTG-TEST-0379, MASTG-TEST-0380
// @xraygun autorun: true
// @xraygun priority: 56
// @xraygun bridges: objc
// @xraygun params: {"rate": 5, "js_head": 120, "rescan_seconds": [3, 15], "backtrace_frames": 6}
// @xraygun description: WKUserContentController 스크립트 메시지 처리기·사용자 스크립트 등록(콘텐츠 월드 구분), evaluateJavaScript·callAsyncJavaScript 실행, 앱 처리기의 메시지 수신(이름·본문) 관측
// @xraygun version: 1
//
// Evidence for PLATFORM-08 on iOS (static MASTG-TEST-0376 native bridge APIs, MASTG-TEST-0377 evaluateJavaScript as bridge reply,
// MASTG-TEST-0379 evaluateJavaScript without content world isolation, MASTG-TEST-0380 sensitive data written into the DOM). Registrations
// record the handler name, the handler class and the content world (page world for the legacy APIs; default client or named worlds are
// isolated custom worlds). Executed JavaScript is reduced to its first js_head characters and tagged sensitive when it carries a
// secret shape. Messages received by the app's WKScriptMessageHandler classes are reported with the message name, the body type and the
// body values. Unless mask_mode is off the JavaScript head is masked and message bodies are reduced to their dictionary keys. Nothing
// is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 5);
  const JS_HEAD = Number(P.js_head || 120);
  const RESCAN = (Array.isArray(P.rescan_seconds) ? P.rescan_seconds : [3, 15]).map(Number).filter(function (s) { return s > 0; });
  const BT = Number(P.backtrace_frames || 6);
  const SECRET_RX = /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|Bearer\s+[A-Za-z0-9._\-=]{16,}|(token|password|secret|session|apikey|api_key)[\x22\x27]?\s*[:=]\s*[\x22\x27]?[^\s\x22\x27,;)]{6,}/i;
  const SECRET_NAME_RX = /(?:token|password|secret|session|apikey|api_key)$/i;
  const JS_TID = Process.getCurrentThreadId();
  const depth = {};
  const scriptWorlds = {};    // WKUserScript handle → world 설명
  const handlerImps = {};
  let pageWorld = null, defaultWorld = null;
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
    if (hooked === 0) xr.progress("unsupported", { detail: "WebKit 미로드 → WKUserContentController·WKWebView 미후킹" });
    else xr.progress("hooked", { hooked: hooked, failed: failed });
  }
  function raw(p, n) {
    if (!p || p.isNull()) return null;
    try { const s = new ObjC.Object(p).toString(); return s.length > (n || 512) ? s.slice(0, n || 512) : s; } catch (e) { return null; }
  }
  function className(p) { if (!p || p.isNull()) return "nil"; try { return new ObjC.Object(p).$className; } catch (e) { return "?"; } }
  function enter(tid) { depth[tid] = (depth[tid] || 0) + 1; return depth[tid] === 1; }
  function leave(tid) { const d = (depth[tid] || 1) - 1; if (d <= 0) delete depth[tid]; else depth[tid] = d; }
  function worldOf(p) {
    // WKContentWorld: pageWorld 는 페이지 스크립트와 공유, 그 외(defaultClient·이름 지정)는 격리 월드
    if (!p || p.isNull()) return { kind: "page-world", label: "page(default)" };
    try {
      if (pageWorld === null) { const W = ObjC.classes.WKContentWorld; pageWorld = W.pageWorld().handle.toString(); defaultWorld = W.defaultClientWorld().handle.toString(); }
    } catch (e) { pageWorld = ""; defaultWorld = ""; }
    const h = p.toString();
    if (h === pageWorld) return { kind: "page-world", label: "page" };
    if (h === defaultWorld) return { kind: "custom-world", label: "defaultClient" };
    let name = "?";
    try { const n = new ObjC.Object(p).name(); name = n === null ? "unnamed" : n.toString(); } catch (e) { name = "?"; }
    return { kind: "custom-world", label: xr.maskLike(xr.trunc(name, 40)) };
  }
  function jsHead(p) {
    const js = raw(p, Math.max(JS_HEAD * 4, 512)) || "";
    return { text: js, head: xr.maskLike(xr.trunc(js.replace(/\s+/g, " "), JS_HEAD)) };
  }
  function sensitiveSource(text) { return xr.value.evident(text, "") || xr.value.paired(text, SECRET_NAME_RX, 6); }      // SECRET_RX 는 마스킹 사용 시 가릴 범위이다
  function doubtful(text) {
    const note = sensitiveSource(text) ? "" : xr.value.doubt(text, "", SECRET_NAME_RX);
    return note ? [note] : [];
  }
  function emit(api, args, tags, ctx, test) {
    if (!xr.ratelimit("bridge", RATE)) return;
    xr.evidence(api, args, { tags: tags, items: ["PLATFORM-08"], test: test, backtrace: xr.bt(ctx, BT) });
  }

  // ---------------------------------------------------------------- 메시지 처리기·사용자 스크립트 등록
  function handlerRegistration(sel, handlerIdx, worldIdx, nameIdx, reply) {
    objcAttach("WKUserContentController", sel, {
      onEnter: function (args) {
        this.top = enter(this.threadId);
        if (!this.top) return;
        const w = worldIdx >= 0 ? worldOf(args[worldIdx]) : { kind: "page-world", label: "page(legacy)" };
        const tags = ["bridge", w.kind];
        const shown = ["name=" + xr.maskLike(xr.trunc(raw(args[nameIdx], 80) || "?", 80)), "handler=" + className(args[handlerIdx]), "world=" + w.label, "reply=" + reply];
        emit("-[WKUserContentController " + sel.slice(2) + "]", shown, tags, this.context, reply ? "MASTG-TEST-0377" : "MASTG-TEST-0376");
      },
      onLeave: function () { leave(this.threadId); }
    });
  }
  handlerRegistration("- addScriptMessageHandler:name:", 2, -1, 3, false);
  handlerRegistration("- addScriptMessageHandler:contentWorld:name:", 2, 3, 4, false);
  handlerRegistration("- addScriptMessageHandlerWithReply:contentWorld:name:", 2, 3, 4, true);
  objcAttach("WKUserScript", "- initWithSource:injectionTime:forMainFrameOnly:inContentWorld:", {
    onEnter: function (args) { this.world = worldOf(args[5]); },
    onLeave: function (retval) { if (!retval.isNull()) scriptWorlds[retval.toString()] = this.world; }
  });
  objcAttach("WKUserContentController", "- addUserScript:", {
    onEnter: function (args) {
      if (args[2].isNull()) return;
      const s = new ObjC.Object(args[2]);
      const w = scriptWorlds[args[2].toString()] || { kind: "page-world", label: "page(default)" };
      const src = jsHead(s.source().handle);
      const tags = ["user-script", w.kind];
      const secret = SECRET_RX.test(src.text);
      if (sensitiveSource(src.text)) tags.push("sensitive");
      const shown = ["injection=" + (Number(s.injectionTime()) === 0 ? "documentStart" : "documentEnd"), "mainFrameOnly=" + !!s.isForMainFrameOnly(), "world=" + w.label,
        "source=" + (secret && xr.mask !== "off" ? "<masked:" + src.head.length + ">" : src.head)];
      emit("-[WKUserContentController addUserScript:]", shown.concat(doubtful(src.text)), tags, this.context, "MASTG-TEST-0376");
    }
  });
  objcAttach("WKUserContentController", "- removeScriptMessageHandlerForName:", {
    onEnter: function (args) { xr.log("info", "스크립트 메시지 처리기 해제: " + xr.maskLike(xr.trunc(raw(args[2], 80) || "?", 80))); }
  });

  // ---------------------------------------------------------------- JavaScript 실행 (레거시는 페이지 월드)
  function evaluate(sel, jsIdx, worldIdx, test) {
    objcAttach("WKWebView", sel, {
      onEnter: function (args) {
        this.top = enter(this.threadId);
        if (!this.top) return;
        const src = jsHead(args[jsIdx]);
        if (!xr.once("js:" + sel + ":" + xr.redact(src.head))) return;
        const w = worldIdx >= 0 ? worldOf(args[worldIdx]) : { kind: "page-world", label: "page(legacy)" };
        const tags = [w.kind];
        const secret = SECRET_RX.test(src.text);
        if (sensitiveSource(src.text)) tags.push("sensitive");
        const shown = ["world=" + w.label, "js=" + (secret && xr.mask !== "off" ? "<masked:" + src.head.length + ">" : src.head)];
        emit("-[WKWebView " + sel.slice(2) + "]", shown.concat(doubtful(src.text)), tags, this.context, tags.indexOf("sensitive") >= 0 ? "MASTG-TEST-0380" : test);
      },
      onLeave: function () { leave(this.threadId); }
    });
  }
  evaluate("- evaluateJavaScript:completionHandler:", 2, -1, "MASTG-TEST-0379");
  evaluate("- evaluateJavaScript:inFrame:inContentWorld:completionHandler:", 2, 4, "MASTG-TEST-0379");
  evaluate("- callAsyncJavaScript:arguments:inFrame:inContentWorld:completionHandler:", 2, 5, "MASTG-TEST-0379");

  // ---------------------------------------------------------------- 앱 처리기의 메시지 수신 (WKScriptMessageHandler 구현)
  function messageInfo(msgPtr) {
    const m = new ObjC.Object(msgPtr);
    const name = m.name() !== null ? m.name().toString() : "?";
    const body = m.body();
    let bodyType = "nil", keys = [], text = [];
    if (body !== null) {
      bodyType = body.$className;
      if (body.respondsToSelector_(ObjC.selector("allKeys"))) {
        const k = body.allKeys();
        const n = Math.min(Number(k.count()), 12);
        for (let i = 0; i < n; i++) {
          const key = xr.maskLike(xr.trunc(k.objectAtIndex_(i).toString(), 30));
          keys.push(xr.mask === "off" ? key + "=" + xr.trunc(String(body.objectForKey_(k.objectAtIndex_(i))), 60) : key);
        }
      } else if (xr.mask === "off") text = ["text=" + xr.trunc(body.toString(), 120)];
    }
    let frame = "?", origin = "?";
    try {
      const f = m.frameInfo();
      if (f !== null) { frame = f.isMainFrame() ? "main" : "sub"; const o = f.securityOrigin(); if (o !== null) origin = o.protocol().toString() + "://" + o.host().toString(); }
    } catch (e) { /* 프레임 정보 없음 */ }
    const shown = xr.argList("keys=", keys);
    return ["name=" + xr.maskLike(xr.trunc(name, 60)), "body=" + bodyType, shown[0], "frame=" + frame, "origin=" + xr.maskLike(origin)].concat(text, shown.slice(1));
  }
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
  function scanHandlers() {
    if (!appDir) return;
    const before = hooked;
    const names = [];
    const map = new ModuleMap(function (m) { return m.path.indexOf(appDir) === 0; });
    ObjC.enumerateLoadedClasses({ ownedBy: map }, { onMatch: function (name) { names.push(name); }, onComplete: function () { } });
    names.forEach(function (cls) {
      ["userContentController:didReceiveScriptMessage:", "userContentController:didReceiveScriptMessage:replyHandler:"].forEach(function (sel) {
        let imp = null;
        try { imp = ownImp(cls, sel); } catch (e) { imp = null; }
        if (imp === null || handlerImps[imp.toString()]) return;
        handlerImps[imp.toString()] = true;
        try {
          xr.attach(imp, listener(cls + " " + sel, {
            onEnter: function (args) {
              if (args[3].isNull()) return;
              const shown = ["handler=" + cls].concat(messageInfo(args[3]));
              if (!xr.ratelimit("message:" + shown[1], 2)) return;
              emit("-[" + cls + " " + sel + "]", shown, ["bridge"], this.context, sel.indexOf("replyHandler") > 0 ? "MASTG-TEST-0377" : "MASTG-TEST-0376");
            }
          }));
          hooked++;
        } catch (e) { failed++; xr.log("warn", cls + " " + sel + " 후킹 실패: " + e); }
      });
    });
    if (hooked !== before) report();
  }

  if (ObjC.classes.WKUserContentController) xr.require(["WKUserContentController - addScriptMessageHandler:name:", "WKUserContentController - addUserScript:"]);
  xr.watchClasses(["WKUserContentController"]);
  if (xr.stage === "early") { try { scanHandlers(); } catch (e) { xr.log("warn", "메시지 처리기 검사 실패: " + e); } }
  else setTimeout(guard("scan", scanHandlers), 300);
  RESCAN.forEach(function (sec) { setTimeout(guard("rescan", scanHandlers), sec * 1000); });
  report();
})();
