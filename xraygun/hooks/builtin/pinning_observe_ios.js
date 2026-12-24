// @xraygun name: pinning_observe_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: NETWORK-06
// @xraygun tests: MASTG-TEST-0244
// @xraygun autorun: true
// @xraygun priority: 46
// @xraygun bridges: objc
// @xraygun params: {"rate": 10, "compare_window_ms": 2000, "scan_swift": true, "backtrace_frames": 6}
// @xraygun description: TrustKit·AFNetworking 피닝 평가, Alamofire 평가자 심볼, SecTrust 체인 접근 뒤 인증서·공개키 비교 시퀀스 관측 (판정은 flow.pinning)
// @xraygun version: 1
//
// Runtime side of MASTG-TEST-0244 on iOS: pinning library decisions (TrustKit, AFNetworking), Alamofire evaluator presence and manual
// SecTrust chain comparisons (SecTrustGetCertificateAtIndex/CopyCertificateChain followed by SecCertificateCopyData or key export on the
// same thread within compare_window_ms). Nothing is bypassed or altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 10);
  const WINDOW = Number(P.compare_window_ms || 2000);
  const SCAN_SWIFT = P.scan_swift !== false;
  const BT = Number(P.backtrace_frames || 6);
  const TSK_DECISION = { 0: "ShouldAllowConnection", 1: "ShouldBlockConnection", 2: "DomainNotPinned" };
  const AF_MODE = { 0: "None", 1: "PublicKey", 2: "Certificate" };
  const chainAccessAt = {};   // tid -> Date.now() of the last SecTrust chain access
  let hooked = 0, failed = 0;

  if (!ObjC.available) { xr.progress("unsupported", { detail: "ObjC 런타임 없음" }); return; }
  const Security = Process.findModuleByName("Security");

  function objcAttach(cls, sel, callbacks) {
    try {
      const klass = ObjC.classes[cls];
      if (!klass || !klass[sel]) return false;
      Interceptor.attach(klass[sel].implementation, callbacks);
      hooked++;
      return true;
    } catch (e) { failed++; xr.log("warn", cls + " " + sel + " 후킹 실패: " + e); return false; }
  }
  function cAttach(name, callbacks) {
    let target = Security ? Security.findExportByName(name) : null;
    if (!target) { try { target = Module.findGlobalExportByName(name); } catch (e) { target = null; } }
    if (!target) { failed++; xr.log("debug", "내보내기 미발견: " + name); return; }
    try { Interceptor.attach(target, callbacks); hooked++; } catch (e) { failed++; xr.log("warn", name + " 후킹 실패: " + e); }
  }
  function pinEvent(api, args, tags, ret, bt) {
    xr.evidence(api, args, { ret: ret, tags: tags, test: "MASTG-TEST-0244", items: ["NETWORK-06"], backtrace: bt || [] });
  }
  function domainsOf(configPtr) {
    try {
      const cfg = new ObjC.Object(configPtr);
      const pinned = cfg.objectForKey_("TSKPinnedDomains");
      if (pinned === null) return [];   // nil 반환은 브리지가 null 로 준다 (ObjC.Object 에는 isNull 이 없음)
      const keys = pinned.allKeys();
      const out = [];
      for (let i = 0; i < keys.count(); i++) out.push(xr.trunc(keys.objectAtIndex_(i).toString(), 60));
      return out;
    } catch (e) { return []; }
  }

  // TrustKit
  if (ObjC.classes.TSKPinningValidator) {
    xr.log("info", "피닝 라이브러리 식별: TrustKit");
    objcAttach("TSKPinningValidator", "- evaluateTrust:forHostname:", {
      onEnter: function (args) { this.host = xr.objcStr(args[3]); this.bt = xr.bt(this.context, BT); },
      onLeave: function (retval) {
        const d = retval.toInt32();
        pinEvent("-[TSKPinningValidator evaluateTrust:forHostname:]", [this.host, "decision=" + (TSK_DECISION[d] || d)],
          [d === 0 ? "pin-ok" : (d === 1 ? "pin-fail" : "pin-config")], String(d), d === 1 ? this.bt : []);
      }
    });
    objcAttach("TrustKit", "+ initSharedInstanceWithConfiguration:", {
      onEnter: function (args) {
        const domains = domainsOf(args[2]);
        pinEvent("+[TrustKit initSharedInstanceWithConfiguration:]", ["domains=" + domains.join(","), "count=" + domains.length], ["pin-config"], "configured", []);
      }
    });
    objcAttach("TrustKit", "- initWithConfiguration:", {
      onEnter: function (args) {
        const domains = domainsOf(args[2]);
        pinEvent("-[TrustKit initWithConfiguration:]", ["domains=" + domains.join(","), "count=" + domains.length], ["pin-config"], "configured", []);
      }
    });
  }
  // AFNetworking
  if (ObjC.classes.AFSecurityPolicy) {
    xr.log("info", "피닝 라이브러리 식별: AFNetworking AFSecurityPolicy");
    objcAttach("AFSecurityPolicy", "- evaluateServerTrust:forDomain:", {
      onEnter: function (args) {
        this.domain = xr.objcStr(args[3]);
        this.mode = -1;
        try { this.mode = Number(new ObjC.Object(args[0]).SSLPinningMode()); } catch (e) { /* property unavailable */ }
        this.bt = xr.bt(this.context, BT);
      },
      onLeave: function (retval) {
        const ok = retval.toInt32() !== 0;
        const tags = this.mode === 0 ? ["pin-config"] : [ok ? "pin-ok" : "pin-fail"];
        pinEvent("-[AFSecurityPolicy evaluateServerTrust:forDomain:]", [this.domain, "mode=" + (AF_MODE[this.mode] || this.mode)], tags, String(ok), ok ? [] : this.bt);
      }
    });
  }
  // Manual SecTrust comparisons
  ["SecTrustCopyCertificateChain", "SecTrustGetCertificateAtIndex", "SecTrustEvaluateWithError", "SecTrustEvaluate"].forEach(function (name) {
    cAttach(name, { onEnter: function () { chainAccessAt[this.threadId] = Date.now(); } });
  });
  ["SecCertificateCopyData", "SecKeyCopyExternalRepresentation", "SecCertificateCopyKey", "SecTrustCopyPublicKey", "SecTrustCopyKey",
   "SecCertificateCopyNormalizedSubjectSequence"].forEach(function (name) {
    cAttach(name, {
      onEnter: function () {
        this.hit = false;
        const t = chainAccessAt[this.threadId];
        if (t === undefined || Date.now() - t > WINDOW) return;
        if (!xr.ratelimit("compare", RATE)) return;
        this.hit = true;
        this.bt = xr.bt(this.context, BT);
      },
      onLeave: function (retval) {
        if (!this.hit) return;
        pinEvent("Security." + name, ["after SecTrust chain access"], ["manual-pin-compare"], retval.isNull() ? "null" : "data", this.bt);
      }
    });
  });
  // Alamofire (Swift) evaluators: symbol presence only, deferred so that startup is not delayed
  if (SCAN_SWIFT) {
    setTimeout(function () {
      try {
        const resolver = new ApiResolver("swift");
        const hits = resolver.enumerateMatches("functions:*PinnedCertificatesTrustEvaluator*").length +
          resolver.enumerateMatches("functions:*PublicKeysTrustEvaluator*").length;
        if (hits > 0) {
          xr.log("info", "피닝 구현 식별: Alamofire ServerTrustEvaluating (" + hits + " 심볼)");
          pinEvent("Alamofire.ServerTrustEvaluating", ["symbols=" + hits], ["pin-config"], "present", []);
        }
      } catch (e) { xr.log("debug", "Swift 심볼 탐색 불가: " + e); }
    }, 1500);
  }

  xr.progress("hooked", { hooked: hooked, failed: failed });
})();
