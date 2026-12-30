// @xraygun name: trust_eval_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: NETWORK-04, NETWORK-06
// @xraygun tests: MASTG-TEST-0282, MASTG-TEST-0283, MASTG-TEST-0284
// @xraygun autorun: true
// @xraygun priority: 45
// @xraygun bridges: java
// @xraygun params: {"rescan_seconds": 10, "max_rescans": 30, "proxy_ca_subject": "mitmproxy|PortSwigger|Burp|Caido|Charles|Fiddler|xraygun", "empty_issuers_as_accept_all": true, "backtrace_frames": 6}
// @xraygun description: 앱 정의 X509TrustManager·HostnameVerifier·WebViewClient.onReceivedSslError·SSLContext.init 호출 관측, 수락 추정(accept-all)·proceed 태그
// @xraygun version: 1
//
// Runtime evidence for NETWORK-04: app-defined trust managers and hostname verifiers are discovered among loaded classes (rescanned
// every rescan_seconds for late-loaded classes) and their decisions recorded. accept-all is set when checkServerTrusted returns for a
// chain issued by a known interception CA (proxy_ca_subject) or by a manager whose getAcceptedIssuers() is empty. Platform classes
// (Conscrypt, android.security.net.config, okhttp3.internal) are never hooked; nothing is altered.
(function () {
  const P = xr.params || {};
  const RESCAN = Number(P.rescan_seconds === undefined ? 10 : P.rescan_seconds);
  const MAX_RESCANS = Number(P.max_rescans || 30);
  const PROXY_RX = new RegExp(String(P.proxy_ca_subject || "mitmproxy|PortSwigger|Burp|Caido|Charles|Fiddler|xraygun"), "i");
  const EMPTY_ISSUERS = P.empty_issuers_as_accept_all !== false;
  const BT = Number(P.backtrace_frames || 6);
  const PLATFORM_RX = /^(java\.|javax\.|android\.|com\.android\.|org\.conscrypt|org\.apache\.harmony|sun\.|dalvik\.|libcore\.|kotlin\.|kotlinx\.|com\.google\.android\.gms\.|okhttp3\.internal\.|org\.chromium\.|com\.datatheorem\.android\.trustkit\.pinning\.OkHostnameVerifier)/;
  // "/u" limits the class search to app loaders: visiting every boot class stalls the first query for about 10 s on a real device.
  // Boot classes are platform code (PLATFORM_RX) except the legacy Apache verifiers below, which apps still pass to HttpsURLConnection.
  // AbstractVerifier declares the boolean verify(String, SSLSession) that HttpsURLConnection calls; its subclasses only add void overloads.
  const BOOT_VERIFIERS = ["org.apache.http.conn.ssl.AbstractVerifier", "org.apache.http.conn.ssl.AllowAllHostnameVerifier",
    "org.apache.http.conn.ssl.BrowserCompatHostnameVerifier", "org.apache.http.conn.ssl.StrictHostnameVerifier"];
  const hookedClasses = {};
  const pendingSslError = {};   // tid -> { host, error }
  let hooked = 0, failed = 0, rescans = 0;

  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  // Wraps every overload so that an exception thrown by the original is observed and re-thrown unchanged.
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
  function cn(principal) {
    try {
      const name = String(principal.getName());
      const m = /CN=([^,]+)/.exec(name);
      return m ? m[1] : xr.trunc(name, 60);
    } catch (e) { return "?"; }
  }
  function className(obj) {
    // 인자 타입이 인터페이스(HostnameVerifier·TrustManager)이면 래퍼에 getClass 가 없다 → Object 로 바꿔 실제 클래스를 읽는다
    try {
      return obj == null ? "null" : String((obj.getClass ? obj : Java.cast(obj, Java.use("java.lang.Object"))).getClass().getName());
    } catch (e) { return xr.str(obj); }
  }
  function implementations(ifaceName, methodName) {
    const found = [];
    const iface = xr.javaUse(ifaceName);
    if (!iface) return found;
    let candidates = BOOT_VERIFIERS.slice();
    try {
      Java.enumerateMethods("*!" + methodName + "/u").forEach(function (group) {
        group.classes.forEach(function (c) { candidates.push(c.name); });
      });
    } catch (e) {
      Java.enumerateLoadedClasses({
        onMatch: function (name) { if (!PLATFORM_RX.test(name)) candidates.push(name); },
        onComplete: function () { }
      });
    }
    candidates.forEach(function (name) {
      if (hookedClasses[name] || PLATFORM_RX.test(name)) return;
      try {
        const k = Java.use(name);
        if (!k.class.isInterface() && iface.class.isAssignableFrom(k.class)) found.push({ name: name, cls: k });
      } catch (e) { /* class not accessible from the app loader */ }
    });
    return found;
  }

  function hookTrustManager(entry) {
    hookedClasses[entry.name] = true;
    wrapOverloads(entry.cls, "checkServerTrusted", function (args, ret, thrown, self) {
      const chain = args[0];
      const authType = args.length > 1 ? xr.str(args[1]) : "";
      let len = 0, subject = "?", issuer = "?";
      try { len = chain == null ? 0 : chain.length; if (len > 0) { subject = cn(chain[0].getSubjectX500Principal()); issuer = cn(chain[0].getIssuerX500Principal()); } } catch (e) { /* ignore */ }
      let acceptedEmpty = false;
      try { const acc = self.getAcceptedIssuers(); acceptedEmpty = acc == null || acc.length === 0; } catch (e) { /* ignore */ }
      const tags = ["trust-eval", "custom-tm"];
      if (thrown === null && (PROXY_RX.test(issuer) || (EMPTY_ISSUERS && acceptedEmpty))) tags.push("accept-all");
      xr.evidence(entry.name + ".checkServerTrusted", [authType, "chain=" + len, "leaf=" + subject, "issuer=" + issuer,
        "acceptedIssuers=" + (acceptedEmpty ? 0 : "n")], { ret: thrown === null ? "returned" : "threw " + xr.trunc(String(thrown), 80),
        tags: tags, test: "MASTG-TEST-0282", items: ["NETWORK-04", "NETWORK-06"], backtrace: xr.bt(undefined, BT) });
    });
  }
  function hookHostnameVerifier(entry) {
    hookedClasses[entry.name] = true;
    javaHook(entry.cls, "verify", function (args, ret) {
      const tags = ["trust-eval"];
      if (ret === true) tags.push("hostname-verifier-true");
      xr.evidence(entry.name + ".verify", [xr.str(args[0])], { ret: String(ret), tags: tags, test: "MASTG-TEST-0283",
        items: ["NETWORK-04"], backtrace: ret === true ? xr.bt(undefined, BT) : [] });
    });
  }
  function hookSslErrorClient(entry) {
    hookedClasses[entry.name] = true;
    javaHook(entry.cls, "onReceivedSslError", function (args) {
      let host = "?", code = "?";
      try { host = String(args[2].getUrl()); code = String(args[2].getPrimaryError()); } catch (e) { /* ignore */ }
      const m = /^[a-z]+:\/\/([^\/:?#]+)/i.exec(host);
      host = m ? m[1] : xr.trunc(host, 60);
      pendingSslError[Process.getCurrentThreadId()] = { host: host, code: code, t: Date.now() };
      xr.evidence(entry.name + ".onReceivedSslError", [host, "primaryError=" + code], { tags: ["trust-eval"], test: "MASTG-TEST-0284",
        items: ["NETWORK-04"], backtrace: xr.bt(undefined, BT) });
    });
  }
  function hookSslErrorHandler(entry) {
    hookedClasses[entry.name] = true;
    ["proceed", "cancel"].forEach(function (m) {
      javaHook(entry.cls, m, function () {
        const pending = pendingSslError[Process.getCurrentThreadId()] || {};
        xr.evidence("android.webkit.SslErrorHandler." + m, [pending.host || "?", "primaryError=" + (pending.code || "?")],
          { tags: m === "proceed" ? ["trust-eval", "proceed"] : ["trust-eval"], test: "MASTG-TEST-0284", items: ["NETWORK-04"] });
      });
    });
  }
  function scan() {
    implementations("javax.net.ssl.X509TrustManager", "checkServerTrusted").forEach(hookTrustManager);
    implementations("javax.net.ssl.HostnameVerifier", "verify").forEach(hookHostnameVerifier);
    implementations("android.webkit.WebViewClient", "onReceivedSslError").forEach(hookSslErrorClient);
    implementations("android.webkit.SslErrorHandler", "proceed").forEach(hookSslErrorHandler);
  }

  Java.perform(function () {
    const SSLContext = xr.javaUse("javax.net.ssl.SSLContext");
    if (!SSLContext) { xr.progress("unsupported", { detail: "javax.net.ssl.SSLContext 클래스 미발견" }); return; }
    javaHook(SSLContext, "init", function (args) {
      const tms = args[1];
      let names = [];
      try { for (let i = 0; tms != null && i < tms.length; i++) names.push(className(tms[i])); } catch (e) { names = ["?"]; }
      const custom = names.some(function (n) { return n !== "null" && !PLATFORM_RX.test(n); });
      xr.evidence("javax.net.ssl.SSLContext.init", [names.length ? names.join(",") : "platform-default"],
        { tags: custom ? ["trust-eval", "custom-tm"] : ["trust-eval"], test: "MASTG-TEST-0282", items: ["NETWORK-04"] });
    });
    const HttpsURLConnection = xr.javaUse("javax.net.ssl.HttpsURLConnection");
    ["setDefaultHostnameVerifier", "setDefaultSSLSocketFactory", "setHostnameVerifier", "setSSLSocketFactory"].forEach(function (m) {
      javaHook(HttpsURLConnection, m, function (args) {
        const name = className(args[0]);
        xr.evidence("javax.net.ssl.HttpsURLConnection." + m, [name], { tags: PLATFORM_RX.test(name) ? ["trust-eval"] : ["trust-eval", "custom-tm"],
          test: "MASTG-TEST-0283", items: ["NETWORK-04"] });
      });
    });
    const ClientBuilder = xr.javaUse("okhttp3.OkHttpClient$Builder");
    if (ClientBuilder) {
      ["hostnameVerifier", "sslSocketFactory"].forEach(function (m) {
        javaHook(ClientBuilder, m, function (args) {
          const names = Array.prototype.map.call(args, className);
          const custom = names.some(function (n) { return !PLATFORM_RX.test(n); });
          xr.evidence("okhttp3.OkHttpClient$Builder." + m, names, { tags: custom ? ["trust-eval", "custom-tm"] : ["trust-eval"],
            test: "MASTG-TEST-0282", items: ["NETWORK-04"] });
        });
      });
    }
    scan();
    if (RESCAN > 0) {
      const timer = setInterval(function () {
        rescans++;
        if (rescans > MAX_RESCANS) { clearInterval(timer); return; }
        try { Java.perform(scan); } catch (e) { xr.log("debug", "재탐색 실패: " + e); }
      }, RESCAN * 1000);
    }
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
