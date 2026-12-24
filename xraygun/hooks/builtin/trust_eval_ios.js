// @xraygun name: trust_eval_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: NETWORK-04, NETWORK-06
// @xraygun tests: MASTG-TEST-0396, MASTG-TEST-0397
// @xraygun autorun: true
// @xraygun priority: 44
// @xraygun bridges: objc
// @xraygun params: {"rate": 10, "observe_disposition": true, "rescan_seconds": [3, 15], "backtrace_frames": 6}
// @xraygun description: 앱 클래스의 URLSession·WKNavigationDelegate·NSURLConnection 인증 챌린지 처리기, SecTrustEvaluate·앵커 지정·NSURLCredential(trust) 생성과 처분 값 관측, 평가 없는 신뢰 수락 태그
// @xraygun version: 1
//
// Runtime evidence for NETWORK-04 on iOS (static MASTG-TEST-0396 URLSessionDelegate and MASTG-TEST-0397 WKNavigationDelegate bypassing
// certificate validation; the verdict comes from the untrusted-CA proxy test in flow.pinning). Challenge handlers implemented by the
// app's own classes and embedded frameworks are found by scanning their loaded classes (own implementations only). The serverTrust of
// each challenge is followed: an NSURLCredential built from a trust that the app never evaluated (SecTrustEvaluate*) is tagged
// accept-all; evaluation results, custom anchors, hostname-less policies and exceptions are tagged trust-eval or custom-anchor. With
// observe_disposition the completion handler's disposition is read from the CFNetwork completion block (observation only; the first
// challenge after load can be missed). The app's own challenge handlers, the SecTrust evaluations they or the app run and custom
// anchors are manual pinning candidates and are also hinted to NETWORK-06 (evidence-only row, verdict from flow.pinning), as
// trust_eval_android hints app-defined checkServerTrusted; credentials, dispositions, policies, exceptions and SecureTransport options stay
// NETWORK-04 evidence. Nothing is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 10);
  const DISPOSITION = P.observe_disposition !== false;
  const RESCAN = (Array.isArray(P.rescan_seconds) ? P.rescan_seconds : [3, 15]).map(Number).filter(function (s) { return s > 0; });
  const BT = Number(P.backtrace_frames || 6);
  const DISPOSITION_NAME = { 0: "useCredential", 1: "performDefaultHandling", 2: "cancel", 3: "rejectProtectionSpace" };
  const TRUST_RESULT = { 0: "invalid", 1: "proceed", 2: "confirm", 3: "deny", 4: "unspecified", 5: "recoverableTrustFailure", 6: "fatalTrustFailure", 7: "otherError" };
  const TRUST_ITEMS = ["NETWORK-04"];
  const PIN_ITEMS = ["NETWORK-04", "NETWORK-06"];   // 앱 처리기의 신뢰 평가·앵커 지정: 수동 피닝 후보로 NETWORK-06 증적 전용 행에도 전달
  const HANDLERS = [
    ["- URLSession:didReceiveChallenge:completionHandler:", 3, 4, "MASTG-TEST-0396"],
    ["- URLSession:task:didReceiveChallenge:completionHandler:", 4, 5, "MASTG-TEST-0396"],
    ["- webView:didReceiveAuthenticationChallenge:completionHandler:", 3, 4, "MASTG-TEST-0397"],
    ["- connection:willSendRequestForAuthenticationChallenge:", 3, -1, "MASTG-TEST-0396"],
    ["- connection:didReceiveAuthenticationChallenge:", 3, -1, "MASTG-TEST-0396"]
  ];
  const JS_TID = Process.getCurrentThreadId();
  const trusts = {};        // SecTrustRef → { host, cls, t, evaluated, result, anchors }
  const credTrust = {};     // NSURLCredential → SecTrustRef
  const weakPolicies = {};  // SecPolicyRef → 설명 (호스트 이름 미검사)
  const invokeHooked = {};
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
  function exportOf(mod, name) {
    let p = null;
    try { const m = mod ? Process.findModuleByName(mod) : null; p = m ? m.findExportByName(name) : null; } catch (e) { p = null; }
    if (!p) { try { p = Module.findGlobalExportByName(name); } catch (e) { p = null; } }
    return p;
  }
  function cAttach(mod, name, callbacks) {
    const target = exportOf(mod, name);
    if (!target) { xr.log("debug", "내보내기 미발견: " + name); return false; }
    try { Interceptor.attach(target, listener(name, callbacks)); hooked++; return true; } catch (e) { failed++; xr.log("warn", name + " 후킹 실패: " + e); return false; }
  }
  function report() {
    if (hooked === 0) xr.progress("unsupported", { detail: "Security 신뢰 평가 API 미발견" });
    else xr.progress("hooked", { hooked: hooked, failed: failed });
  }
  function raw(p, n) {
    if (!p || p.isNull()) return null;
    try { const s = new ObjC.Object(p).toString(); return s.length > (n || 256) ? s.slice(0, n || 256) : s; } catch (e) { return null; }
  }
  let appDir = "";
  try { const main = Process.mainModule; appDir = main.path.slice(0, main.path.lastIndexOf("/") + 1); } catch (e) { appDir = ""; }
  function fromApp(addr) {
    try { const m = addr ? Process.findModuleByAddress(addr) : null; return m !== null && appDir.length > 0 && m.path.indexOf(appDir) === 0; } catch (e) { return false; }
  }
  function emit(api, args, tags, ctx, test, items) {
    if (!xr.ratelimit("trust", RATE)) return;
    xr.evidence(api, args, { tags: tags, test: test || "MASTG-TEST-0396", items: items || TRUST_ITEMS, backtrace: xr.bt(ctx, BT) });
  }
  function trustState(trust) {
    const k = trust.toString();
    let s = trusts[k];
    if (!s) {
      const keys = Object.keys(trusts);
      if (keys.length > 256) delete trusts[keys[0]];
      s = trusts[k] = { host: "-", cls: "-", t: Date.now(), evaluated: false, result: "-", anchors: false };
    }
    return s;
  }

  // ---------------------------------------------------------------- 앱 클래스의 챌린지 처리기 (자체 구현만)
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
  function hookInvoke(blockPtr) {
    // CFNetwork 완료 블록의 invoke 함수에서 처분 값 관측 (블록·인자는 바꾸지 않음)
    if (!DISPOSITION || blockPtr.isNull()) return;
    let invoke;
    try { invoke = blockPtr.add(16).readPointer().strip(); } catch (e) { return; }
    const key = invoke.toString();
    if (invokeHooked[key]) return;
    invokeHooked[key] = true;
    setTimeout(guard("disposition_hook", function () {
      try {
        Interceptor.attach(invoke, listener("completionHandler", {
          onEnter: function (args) {
            const disposition = args[1].toInt32();
            if (DISPOSITION_NAME[disposition] === undefined) return;
            const cred = args[2];
            const tk = cred.isNull() ? undefined : credTrust[cred.toString()];
            const s = tk !== undefined ? trusts[tk] : undefined;
            const tags = [];
            if (disposition === 0 && s !== undefined && !s.evaluated) tags.push("accept-all");
            else tags.push("trust-eval");
            const shown = ["disposition=" + DISPOSITION_NAME[disposition], "host=" + (s ? xr.maskLike(s.host) : "-"), "evaluated=" + (s ? s.evaluated : "unknown")];
            emit("completionHandler(NSURLSessionAuthChallengeDisposition)", shown, tags, this.context, "MASTG-TEST-0396");
          }
        }));
        hooked++;
      } catch (e) { xr.log("debug", "완료 블록 후킹 불가: " + e); }
    }), 0);
  }
  function hookHandler(className, spec) {
    const imp = ownImp(className, spec[0].slice(2));
    if (imp === null) return;
    const key = imp.toString();
    if (handlerImps[key]) return;
    handlerImps[key] = true;
    try {
      Interceptor.attach(imp, listener(className + " " + spec[0], {
        onEnter: function (args) {
          const challenge = new ObjC.Object(args[spec[1]]);
          const space = challenge.protectionSpace();
          if (space === null) return;
          const method = space.authenticationMethod().toString();
          if (method !== "NSURLAuthenticationMethodServerTrust") return;
          const trust = space.serverTrust();
          const host = space.host() !== null ? space.host().toString() : "-";
          if (trust && !trust.isNull()) { const s = trustState(trust); s.host = host; s.cls = className; s.t = Date.now(); s.evaluated = false; }
          if (spec[2] >= 0) hookInvoke(args[spec[2]]);
          if (!xr.once("handler:" + className + ":" + host)) return;
          const shown = ["delegate=" + className, "host=" + xr.maskLike(host), "handler=" + spec[0].slice(2)];
          emit(className + " " + spec[0].slice(2), shown, ["trust-eval"], this.context, spec[3], PIN_ITEMS);
        }
      }));
      hooked++;
      xr.log("info", "인증 챌린지 처리기 발견: " + className + " " + spec[0]);
    } catch (e) { failed++; xr.log("warn", className + " " + spec[0] + " 후킹 실패: " + e); }
  }
  function scanHandlers() {
    const before = hooked;
    const names = appClassNames();
    names.forEach(function (n) { HANDLERS.forEach(function (spec) { try { hookHandler(n, spec); } catch (e) { /* 클래스 해석 실패 */ } }); });
    if (hooked !== before) report();
    return names.length;
  }

  // ---------------------------------------------------------------- 신뢰 평가·앵커·정책
  function evaluated(trust, result, api, ctx, retAddr) {
    if (trust.isNull()) return;
    const known = trusts[trust.toString()] !== undefined;
    const s = trustState(trust);
    s.evaluated = true;
    s.result = result;
    if (!known && !fromApp(retAddr)) return;     // 시스템 기본 평가는 증적에서 제외
    if (!xr.once("eval:" + api + ":" + s.host + ":" + result)) return;
    const shown = ["host=" + xr.maskLike(s.host), "result=" + result, "delegate=" + s.cls];
    emit(api, shown, ["trust-eval"], ctx, "MASTG-TEST-0396", PIN_ITEMS);
  }
  cAttach("Security", "SecTrustEvaluateWithError", {
    onEnter: function (args) { this.trust = args[0]; },
    onLeave: function (retval) { evaluated(this.trust, String((retval.toInt32() & 0xff) !== 0), "SecTrustEvaluateWithError", this.context, this.returnAddress); }
  });
  cAttach("Security", "SecTrustEvaluate", {
    onEnter: function (args) { this.trust = args[0]; this.out = args[1]; },
    onLeave: function (retval) {
      let r = "?";
      try { if (!this.out.isNull()) r = TRUST_RESULT[this.out.readU32()] || String(this.out.readU32()); } catch (e) { r = "?"; }
      evaluated(this.trust, "status=" + retval.toInt32() + " result=" + r, "SecTrustEvaluate", this.context, this.returnAddress);
    }
  });
  ["SecTrustEvaluateAsync", "SecTrustEvaluateAsyncWithError"].forEach(function (name) {
    cAttach("Security", name, { onEnter: function (args) { evaluated(args[0], "async", name, this.context, this.returnAddress); } });
  });
  cAttach("Security", "SecTrustSetAnchorCertificates", {
    onEnter: function (args) {
      if (args[0].isNull()) return;
      const s = trustState(args[0]);
      s.anchors = true;
      let n = -1;
      try { n = args[1].isNull() ? 0 : Number(new ObjC.Object(args[1]).count()); } catch (e) { n = -1; }
      if (!xr.once("anchors:" + s.host + ":" + n)) return;
      const shown = ["host=" + xr.maskLike(s.host), "anchors=" + n];
      emit("SecTrustSetAnchorCertificates", shown, ["custom-anchor"], this.context, "MASTG-TEST-0396", PIN_ITEMS);
    }
  });
  cAttach("Security", "SecTrustSetAnchorCertificatesOnly", {
    onEnter: function (args) {
      const only = (args[1].toInt32() & 0xff) !== 0;
      if (!xr.once("anchorsOnly:" + only)) return;
      const shown = ["anchorCertificatesOnly=" + only];
      emit("SecTrustSetAnchorCertificatesOnly", shown, ["custom-anchor"], this.context, "MASTG-TEST-0396", PIN_ITEMS);
    }
  });
  cAttach("Security", "SecPolicyCreateBasicX509", { onLeave: function (retval) { if (!retval.isNull()) weakPolicies[retval.toString()] = "basicX509"; } });
  cAttach("Security", "SecPolicyCreateSSL", {
    onEnter: function (args) { this.noHost = args[1].isNull(); },
    onLeave: function (retval) { if (this.noHost && !retval.isNull()) weakPolicies[retval.toString()] = "SSL(hostname=nil)"; }
  });
  cAttach("Security", "SecTrustSetPolicies", {
    onEnter: function (args) {
      let desc = weakPolicies[args[1].toString()];
      if (desc === undefined) {
        try {
          const arr = new ObjC.Object(args[1]);
          if (arr.respondsToSelector_(ObjC.selector("count"))) {
            const n = Math.min(Number(arr.count()), 8);
            for (let i = 0; i < n && desc === undefined; i++) desc = weakPolicies[arr.objectAtIndex_(i).handle.toString()];
          }
        } catch (e) { desc = undefined; }
      }
      if (desc === undefined || !fromApp(this.returnAddress)) return;
      const shown = ["policy=" + desc, "hostname=unchecked"];
      emit("SecTrustSetPolicies", shown, ["trust-eval"], this.context, "MASTG-TEST-0396");
    }
  });
  cAttach("Security", "SecTrustSetExceptions", {
    onEnter: function (args) {
      if (!fromApp(this.returnAddress)) return;
      const s = args[0].isNull() ? null : trustState(args[0]);
      const shown = ["host=" + (s ? xr.maskLike(s.host) : "-"), "exceptions=" + !args[1].isNull()];
      emit("SecTrustSetExceptions", shown, ["trust-eval"], this.context, "MASTG-TEST-0396");
    }
  });
  cAttach("Security", "SSLSetSessionOption", {
    onEnter: function (args) {
      // kSSLSessionOptionBreakOnServerAuth(0)=true: 서버 인증서 평가를 앱이 직접 수행
      if (args[1].toInt32() !== 0 || (args[2].toInt32() & 0xff) === 0) return;
      const shown = ["kSSLSessionOptionBreakOnServerAuth=true"];
      emit("SSLSetSessionOption", shown, ["trust-eval"], this.context, "MASTG-TEST-0396");
    }
  });

  // ---------------------------------------------------------------- NSURLCredential(trust): 평가 없는 수락 판별
  function credentialFromTrust(api, trustPtr, retval, ctx, retAddr) {
    if (trustPtr.isNull() || !fromApp(retAddr)) return;
    const known = trusts[trustPtr.toString()];
    const s = trustState(trustPtr);
    if (!retval.isNull()) {
      credTrust[retval.toString()] = trustPtr.toString();
      const keys = Object.keys(credTrust);
      if (keys.length > 256) delete credTrust[keys[0]];
    }
    const tags = s.evaluated ? ["trust-eval"] : ["accept-all"];
    if (!xr.once("cred:" + s.host + ":" + s.evaluated + ":" + s.anchors)) return;
    const shown = ["host=" + xr.maskLike(s.host), "evaluated=" + s.evaluated, "result=" + s.result, "customAnchors=" + s.anchors, "context=" + (known ? s.cls : "unknown")];
    emit(api, shown, tags, ctx, "MASTG-TEST-0396");
  }
  [["NSURLCredential", "+ credentialForTrust:"], ["NSURLCredential", "- initWithTrust:"]].forEach(function (pair) {
    const l = xr.objcHook(pair[0], pair[1], function (a, ret, ctx) {
      if (ctx.threadId === JS_TID) return;
      credentialFromTrust((pair[1].charAt(0) === "+" ? "+[" : "-[") + pair[0] + " " + pair[1].slice(2) + "]", a[2], ret, ctx.context, ctx.returnAddress);
    });
    if (l) hooked++; else failed++;
  });

  function initialScan() {
    const n = scanHandlers();
    xr.log("info", "앱 클래스 " + n + "개 검사 → 인증 챌린지 처리기 " + Object.keys(handlerImps).length + "개 후킹");
  }
  if (xr.stage === "early") { try { initialScan(); } catch (e) { xr.log("warn", "처리기 검사 실패: " + e); } }
  else setTimeout(guard("scan", initialScan), 300);
  report();
  RESCAN.forEach(function (sec) { setTimeout(guard("rescan", scanHandlers), sec * 1000); });
})();
