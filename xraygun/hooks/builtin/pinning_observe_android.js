// @xraygun name: pinning_observe_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: NETWORK-06
// @xraygun tests: MASTG-TEST-0244
// @xraygun autorun: true
// @xraygun priority: 46
// @xraygun bridges: java
// @xraygun params: {"backtrace_frames": 6}
// @xraygun description: OkHttp CertificatePinner·TrustKit·네트워크 보안 구성 핀 검증·SSLPeerUnverifiedException 관측, 핀 설정·검증 성공·실패 태그 (판정은 flow.pinning)
// @xraygun version: 1
//
// Runtime side of MASTG-TEST-0244: records where pinning is configured and whether each verification passed or threw. Pins are public
// hashes; only a short prefix is kept. Nothing is bypassed or altered.
(function () {
  const P = xr.params || {};
  const BT = Number(P.backtrace_frames || 6);
  const recentFailure = {};   // tid -> Date.now() of a pinning check that threw (suppresses the duplicate exception event)
  let hooked = 0, failed = 0;

  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  function wrapOverloads(cls, method, onDone) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    try {
      cls[method].overloads.forEach(function (ov) {
        ov.implementation = function () {
          let ret, thrown = null;
          try { ret = ov.apply(this, arguments); } catch (e) { thrown = e; }
          try { onDone(Array.prototype.slice.call(arguments), ret, thrown, this); } catch (e2) { xr.log("warn", method + " 관측 오류: " + e2); }
          if (thrown !== null) throw thrown;
          return ret;
        };
      });
      hooked++;
      return true;
    } catch (e) { failed++; xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); return false; }
  }
  function pinEvent(api, args, tags, ret, withBacktrace) {
    xr.evidence(api, args, { ret: ret, tags: tags, test: "MASTG-TEST-0244", items: ["NETWORK-06"], backtrace: withBacktrace ? xr.bt(undefined, BT) : [] });
  }
  function pinsOf(pinner, host) {
    try { const list = pinner.findMatchingPins(host); if (list != null) return Number(list.size()); } catch (e) { /* okhttp3 < 3.x */ }
    try { const pins = pinner.getPins(); if (pins != null) return Number(pins.size()); } catch (e) { /* no accessor */ }
    return -1;
  }
  function markFailure() { recentFailure[Process.getCurrentThreadId()] = Date.now(); }
  function failedRecently() { const t = recentFailure[Process.getCurrentThreadId()]; return t !== undefined && Date.now() - t < 100; }

  Java.perform(function () {
    const Pinner = xr.javaUse("okhttp3.CertificatePinner");
    if (Pinner) {
      ["check", "check$okhttp"].forEach(function (m) {
        if (typeof Pinner[m] === "undefined") return;
        wrapOverloads(Pinner, m, function (args, ret, thrown, self) {
          const host = args.length > 0 ? String(args[0]) : "?";
          const n = pinsOf(self, host);
          if (thrown !== null) markFailure();
          pinEvent("okhttp3.CertificatePinner." + m, [host, "pins=" + (n < 0 ? "?" : n)], [thrown === null ? "pin-ok" : "pin-fail"],
            thrown === null ? "ok" : "threw " + xr.trunc(String(thrown), 80), thrown !== null);
        });
      });
    }
    const PinnerBuilder = xr.javaUse("okhttp3.CertificatePinner$Builder");
    if (PinnerBuilder) {
      javaHook(PinnerBuilder, "add", function (args) {
        let count = 0, first = "";
        try { const pins = args[1]; count = pins == null ? 0 : pins.length; first = count > 0 ? String(pins[0]) : ""; } catch (e) { /* ignore */ }
        pinEvent("okhttp3.CertificatePinner$Builder.add", [String(args[0]), "pins=" + count, first ? xr.trunc(first, 16) : ""], ["pin-config"], "builder", false);
      });
    }
    const ClientBuilder = xr.javaUse("okhttp3.OkHttpClient$Builder");
    if (ClientBuilder) {
      javaHook(ClientBuilder, "certificatePinner", function (args) {
        let pins = -1;
        try { pins = args[0] == null ? 0 : Number(args[0].getPins().size()); } catch (e) { /* ignore */ }
        pinEvent("okhttp3.OkHttpClient$Builder.certificatePinner", ["pins=" + (pins < 0 ? "?" : pins)], ["pin-config"], "builder", false);
      });
    }

    const PinningTM = xr.javaUse("com.datatheorem.android.trustkit.pinning.PinningTrustManager");
    if (PinningTM) {
      xr.log("info", "피닝 라이브러리 식별: TrustKit");
      wrapOverloads(PinningTM, "checkServerTrusted", function (args, ret, thrown) {
        let host = "?";
        try { host = String(args[2]); } catch (e) { /* 2-arg overload */ }
        if (thrown !== null) markFailure();
        pinEvent("com.datatheorem.android.trustkit.pinning.PinningTrustManager.checkServerTrusted", [host, "chain=" + (args[0] == null ? 0 : args[0].length)],
          [thrown === null ? "pin-ok" : "pin-fail"], thrown === null ? "ok" : "threw " + xr.trunc(String(thrown), 80), thrown !== null);
      });
    }
    const TrustKit = xr.javaUse("com.datatheorem.android.trustkit.TrustKit");
    if (TrustKit) {
      ["initializeWithNetworkSecurityConfiguration", "initializeWithNetworkSecurityConfigurationAndCallback"].forEach(function (m) {
        javaHook(TrustKit, m, function () { pinEvent("com.datatheorem.android.trustkit.TrustKit." + m, [], ["pin-config"], "initialized", false); });
      });
    }

    if ((xr.apiLevel || 0) >= 24) {
      const NscTM = xr.javaUse("android.security.net.config.NetworkSecurityTrustManager");
      if (NscTM && typeof NscTM.checkPins !== "undefined") {
        wrapOverloads(NscTM, "checkPins", function (args, ret, thrown) {
          let chain = 0;
          try { chain = args[0] == null ? 0 : Number(args[0].size()); } catch (e) { /* ignore */ }
          if (thrown !== null) markFailure();
          pinEvent("android.security.net.config.NetworkSecurityTrustManager.checkPins", ["chain=" + chain], [thrown === null ? "pin-ok" : "pin-fail"],
            thrown === null ? "ok" : "threw " + xr.trunc(String(thrown), 80), thrown !== null);
        });
      }
    } else if (xr.once("nsc-unsupported")) {
      xr.evidence("android.security.net.config.NetworkSecurityTrustManager.checkPins", ["apiLevel=" + xr.apiLevel],
        { tags: ["unsupported"], test: "MASTG-TEST-0244", items: ["NETWORK-06"] });
    }

    const SPUE = xr.javaUse("javax.net.ssl.SSLPeerUnverifiedException");
    javaHook(SPUE, "$init", function (args) {
      if (failedRecently()) return;
      pinEvent("javax.net.ssl.SSLPeerUnverifiedException.$init", [xr.maskLike(xr.trunc(args.length ? args[0] : "", 200))], ["pin-fail"], "thrown", true);
    });

    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
