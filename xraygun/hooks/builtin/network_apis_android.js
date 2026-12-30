// @xraygun name: network_apis_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: NETWORK-01, NETWORK-03, AUTH-02
// @xraygun tests: MASTG-TEST-0238, MASTG-TEST-0233
// @xraygun autorun: true
// @xraygun priority: 40
// @xraygun bridges: java
// @xraygun params: {"rate": 20, "tls_ports": [443, 8443], "backtrace_frames": 6, "native_connect": false}
// @xraygun description: URL·OkHttp·SSLContext·Socket·WebView 네트워크 API 관측, 평문 URL·비TLS 소켓·취약 TLS 버전·프록시·Authorization 헤더 태그
// @xraygun version: 1
//
// MASTG-TEST-0238 (network APIs transmitting cleartext) plus TLS configuration evidence for NETWORK-03. Events are deduplicated by host
// (args carry scheme and host only); cleartext/plain-socket/weak-tls events route to every bound item, TLS configuration details
// only to NETWORK-03 and Authorization headers only to AUTH-02 (items hints). A java.net.URL object with an http:// address is not a
// request yet (license links, comparisons): it carries only the url tag (review), and cleartext follows when a connection is opened from it
// or when a socket without TLS connects to the host and port it names (OkHttp with renamed classes shows only these two calls).
// Loopback http:// URLs and sockets (local web server, WebView content served from localhost, a debugger or proxy inside the device) are
// tagged loopback, not cleartext or plain-socket (SEM-12; 10.0.2.2, the emulator host, stays cleartext). When a non-JVM
// network stack is loaded (Flutter, Unity/IL2CPP, Cronet, Mono, bundled libcurl/OpenSSL) the script reports progress.partial so that
// the absence of java.net/OkHttp events is not read as "no cleartext", and hooks libc connect() for plain-socket evidence (SEM-09).
// Cleartext requests, http:// URL objects and plain sockets each have their own rate limit, so a burst of https/TLS calls cannot push them out.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 20);
  const TLS_PORTS = Array.isArray(P.tls_ports) ? P.tls_ports.map(Number) : [443, 8443];
  const BT = Number(P.backtrace_frames || 6);
  const WEAK_PROTO_RX = /^(SSL|SSLv2|SSLv3|TLS_?v?1(\.0|\.1)?|TLSv1|TLSv1\.1)$/i;
  const URL_RX = /^\s*([a-z][a-z0-9+.-]*):\/\/(?:[^\/?#@]*@)?(\[[^\]\/?#]+\]|[^\/:?#]+)(?::(\d+))?/i;      // 사용자 정보는 버리고, IPv6 주소는 대괄호째 읽는다
  const LOOPBACK_RX = /^(localhost|127(\.\d{1,3}){3}|\[?(::|(0:){7})1\]?|0\.0\.0\.0)$/i;
  const NATIVE_STACK_RX = /^(libflutter\.so|libunity\.so|libil2cpp\.so|libcronet[.\w-]*\.so|libmonosgen[.\w-]*\.so|libcurl[.\w-]*\.so)$/;
  const BUNDLED_TLS_RX = /^lib(ssl|crypto|boringssl)[.\w-]*\.so$/;
  const NATIVE_CONNECT = P.native_connect === true;
  const seenConnect = {};
  const DEFAULT_PORTS = { http: 80, ws: 80, ftp: 21 };
  const builtHosts = {}, builtOrder = [];      // 요청 없이 만들어진 평문 주소 객체의 "호스트:포트" → 스킴 (최근 256개)
  let nativeStack = null;
  let hooked = 0, failed = 0;

  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  function hostPort(host, port) { return String(host).toLowerCase().replace(/^\x5b|\x5d$/g, "") + ":" + port; }
  function rememberBuilt(scheme, host, port) {
    const key = hostPort(host, port);
    if (builtHosts[key] === undefined) { builtOrder.push(key); if (builtOrder.length > 256) delete builtHosts[builtOrder.shift()]; }
    builtHosts[key] = scheme;
  }
  function urlEvent(api, raw) {
    const text = raw == null ? "" : String(raw);
    const m = URL_RX.exec(text);
    if (!m) return;
    const scheme = m[1].toLowerCase(), host = m[2];
    const plain = scheme === "http" || scheme === "ws" || scheme === "ftp";
    const loopback = plain && LOOPBACK_RX.test(host);
    const cleartext = plain && !loopback, built = cleartext && api === "java.net.URL.$init";      // 주소 객체만 만든 것: 요청 여부는 아직 모른다
    const port = Number(m[3] || DEFAULT_PORTS[scheme]);
    if (built) rememberBuilt(scheme, host, port);
    else if (cleartext) delete builtHosts[hostPort(host, port)];      // 요청으로 센 주소: 이어지는 소켓 접속을 한 번 더 세지 않는다
    if (!xr.ratelimit(built ? "urlBuilt" : cleartext ? "urlCleartext" : "url", RATE)) return;      // 같은 상한을 나눠 쓰면 https 요청 폭주에 평문 요청이 묻힌다
    const tags = ["url"];
    if (cleartext && !built) tags.push("cleartext");
    if (loopback) tags.push("loopback");
    xr.evidence(api, [scheme, host + (m[3] ? ":" + m[3] : "")], { tags: tags, test: "MASTG-TEST-0238",
      items: cleartext ? [] : ["NETWORK-03"], backtrace: cleartext ? xr.bt(undefined, BT) : [] });
  }
  function protoTags(list) {
    const names = (list || []).map(function (p) { return String(p); });
    const weak = names.some(function (p) { return WEAK_PROTO_RX.test(p); });
    return { names: names, weak: weak };
  }
  function tlsConfig(api, args, weak) {
    xr.evidence(api, args, { tags: weak ? ["weak-tls"] : [], test: "MASTG-TEST-0233", items: weak ? [] : ["NETWORK-03"],
      backtrace: weak ? xr.bt(undefined, BT) : [] });
  }
  function authHeader(api, key, value) {
    if (key == null || String(key).toLowerCase() !== "authorization") return;
    const text = value == null ? "" : String(value);
    const parts = text.split(/\s+/, 2);
    const shown = xr.mask === "off" ? xr.trunc(text, 200) : parts.length > 1 ? parts[0] + " <masked:" + (text.length - parts[0].length - 1) + ">" : "<masked:" + text.length + ">";
    xr.evidence(api, [String(key), shown], { tags: ["auth-header"], items: ["AUTH-02"] });
  }
  function className(obj) {
    // 인자 타입이 인터페이스(HostnameVerifier·X509TrustManager)이면 래퍼에 getClass 가 없다 → Object 로 바꿔 실제 클래스를 읽는다
    try {
      return obj == null ? "null" : String((obj.getClass ? obj : Java.cast(obj, Java.use("java.lang.Object"))).getClass().getName());
    } catch (e) { return xr.str(obj); }
  }
  function detectNativeStack() {
    // 비JVM 네트워크 스택: java.net/OkHttp 훅이 보지 못하는 전송 → 미관측을 '평문 없음' 으로 읽지 않도록 partial 로 알린다 (SEM-09)
    const found = [];
    try {
      Process.enumerateModules().forEach(function (mod) {
        const name = String(mod.name || ""), path = String(mod.path || "");
        if (NATIVE_STACK_RX.test(name)) found.push(name);
        else if (BUNDLED_TLS_RX.test(name) && !/^\/(system|apex|vendor|product)\//.test(path)) found.push(name);
      });
    } catch (e) { return null; }
    return found.length ? found.slice(0, 4).join(",") : null;
  }
  function sockaddr(ptr) {
    try {
      const family = ptr.readU16();
      const port = (ptr.add(2).readU8() << 8) | ptr.add(3).readU8();
      if (family === 2) { const b = new Uint8Array(ptr.add(4).readByteArray(4)); return { ip: b[0] + "." + b[1] + "." + b[2] + "." + b[3], port: port }; }
      if (family === 10) {
        const b = new Uint8Array(ptr.add(8).readByteArray(16));
        const parts = [];
        for (let i = 0; i < 16; i += 2) parts.push(((b[i] << 8) | b[i + 1]).toString(16));
        return { ip: parts.join(":"), port: port };
      }
    } catch (e) { /* not an inet sockaddr */ }
    return null;
  }
  function nativeConnect(args) {
    if (args[1] == null || (typeof args[1].isNull === "function" && args[1].isNull())) return;
    const a = sockaddr(args[1]);
    if (a === null || a.port === 53 || a.port === 5353 || LOOPBACK_RX.test(a.ip) || /^(::ffff:)?127\./.test(a.ip)) return;
    const key = a.ip + ":" + a.port;
    if (seenConnect[key] || Object.keys(seenConnect).length > 1024) return;
    seenConnect[key] = true;
    const plain = TLS_PORTS.indexOf(a.port) < 0;
    xr.evidence("libc.connect", [a.ip, "port=" + a.port, nativeStack || "native"], { tags: plain ? ["connect", "plain-socket"] : ["connect"],
      test: "MASTG-TEST-0238", items: plain ? [] : ["NETWORK-03"], module: "libc.so", backtrace: plain ? xr.bt(undefined, BT) : [] });
  }

  Java.perform(function () {
    const URL = xr.javaUse("java.net.URL");
    if (!URL) { xr.progress("unsupported", { detail: "java.net.URL 클래스 미발견" }); return; }
    javaHook(URL, "$init", function (args) {
      if (args.length === 1) urlEvent("java.net.URL.$init", args[0]);
      else if (args.length >= 3 && typeof args[0] === "string") urlEvent("java.net.URL.$init", args[0] + "://" + args[1] + (typeof args[2] === "number" && args[2] > 0 ? ":" + args[2] : ""));
    });
    javaHook(URL, "openConnection", function (args, ret, self) {
      let spec = ""; try { spec = String(self.toString()); } catch (e) { return; }
      urlEvent("java.net.URL.openConnection", spec);
    });
    ["openStream", "getContent"].forEach(function (m) {      // openConnection 을 거치지만 미리 컴파일된 코드에 합쳐져 있으면 그 훅이 불리지 않는다
      javaHook(URL, m, function (args, ret, self) {
        let spec = ""; try { spec = String(self.toString()); } catch (e) { return; }
        urlEvent("java.net.URL." + m, spec);
      });
    });

    const OldRequestBuilder = xr.javaUse("com.squareup.okhttp.Request$Builder");      // OkHttp 2
    if (OldRequestBuilder) javaHook(OldRequestBuilder, "url", function (args) { urlEvent("com.squareup.okhttp.Request$Builder.url", xr.str(args[0]).replace(/^<masked:\d+>$/, "")); });
    const RequestBuilder = xr.javaUse("okhttp3.Request$Builder");
    if (RequestBuilder) {
      javaHook(RequestBuilder, "url", function (args) { urlEvent("okhttp3.Request$Builder.url", xr.str(args[0]).replace(/^<masked:\d+>$/, "")); });
      ["header", "addHeader"].forEach(function (m) {
        javaHook(RequestBuilder, m, function (args) { authHeader("okhttp3.Request$Builder." + m, args[0], args[1]); });
      });
    }
    const ClientBuilder = xr.javaUse("okhttp3.OkHttpClient$Builder");
    if (ClientBuilder) {
      javaHook(ClientBuilder, "connectionSpecs", function (args) {
        let names = [], weak = false, cleartext = false;
        try {
          const list = args[0];
          const n = list.size();
          for (let i = 0; i < n; i++) {
            const spec = Java.cast(list.get(i), xr.javaUse("okhttp3.ConnectionSpec"));
            if (!spec.isTls()) { cleartext = true; names.push("CLEARTEXT"); continue; }
            const versions = spec.tlsVersions();
            if (versions != null) {
              const m = versions.size();
              for (let j = 0; j < m; j++) {
                const v = String(versions.get(j).toString());
                names.push(v);
                if (/TLS_1_0|TLS_1_1|SSL_3_0|TLSv1$|TLSv1\.1/.test(v)) weak = true;
              }
            }
          }
        } catch (e) { names.push("spec 해석 불가"); }
        const tags = [];
        if (weak) tags.push("weak-tls");
        if (cleartext) tags.push("cleartext");
        xr.evidence("okhttp3.OkHttpClient$Builder.connectionSpecs", [xr.trunc(names.join(","), 200)],
          { tags: tags, test: "MASTG-TEST-0233", items: tags.length ? [] : ["NETWORK-03"] });
      });
      ["sslSocketFactory", "hostnameVerifier", "certificatePinner"].forEach(function (m) {
        javaHook(ClientBuilder, m, function (args) {
          tlsConfig("okhttp3.OkHttpClient$Builder." + m, Array.prototype.map.call(args, className), false);
        });
      });
      ["proxy", "proxySelector"].forEach(function (m) {
        javaHook(ClientBuilder, m, function (args) {
          xr.evidence("okhttp3.OkHttpClient$Builder." + m, [xr.str(args[0])], { tags: ["proxy-set"], items: ["NETWORK-03"] });
        });
      });
    }

    const SSLContext = xr.javaUse("javax.net.ssl.SSLContext");
    javaHook(SSLContext, "getInstance", function (args) {
      const proto = String(args[0]);
      const weak = WEAK_PROTO_RX.test(proto) && proto.toUpperCase() !== "TLS";
      tlsConfig("javax.net.ssl.SSLContext.getInstance", [proto].concat(args.length > 1 ? ["provider=" + xr.str(args[1])] : []), weak);
    });
    const SSLParameters = xr.javaUse("javax.net.ssl.SSLParameters");
    javaHook(SSLParameters, "setProtocols", function (args) {
      const info = protoTags(args[0]);
      tlsConfig("javax.net.ssl.SSLParameters.setProtocols", [info.names.join(",")], info.weak);
    });
    ["com.android.org.conscrypt.ConscryptFileDescriptorSocket", "com.android.org.conscrypt.ConscryptEngineSocket",
     "com.android.org.conscrypt.OpenSSLSocketImpl"].forEach(function (name) {
      const cls = xr.javaUse(name);
      if (!cls || typeof cls.setEnabledProtocols === "undefined") return;
      javaHook(cls, "setEnabledProtocols", function (args) {
        const info = protoTags(args[0]);
        if (!info.weak && !xr.ratelimit("protocols", 2)) return;
        tlsConfig(name + ".setEnabledProtocols", [info.names.join(",")], info.weak);
      });
    });

    const Socket = xr.javaUse("java.net.Socket");
    const InetSocketAddress = xr.javaUse("java.net.InetSocketAddress");
    javaHook(Socket, "connect", function (args, ret, self) {
      let host = "?", port = 0;
      try { const a = Java.cast(args[0], InetSocketAddress); host = String(a.getHostString()); port = Number(a.getPort()); } catch (e) { /* unix socket */ }
      const name = className(self);
      const tls = /SSL|Conscrypt/i.test(name);
      const loopback = LOOPBACK_RX.test(host), plain = !tls && !loopback && TLS_PORTS.indexOf(port) < 0;
      const scheme = plain ? builtHosts[hostPort(host, port)] : undefined;      // 앞서 만든 평문 주소의 호스트·포트에 TLS 없이 접속: 그 주소로 보낸 요청이다
      if (!xr.ratelimit(scheme ? "urlCleartext" : plain ? "connectPlain" : "connect", RATE)) return;
      const tags = ["connect"];
      if (plain) tags.push("plain-socket");
      if (scheme) tags.push("cleartext");
      if (loopback) tags.push("loopback");
      xr.evidence("java.net.Socket.connect", [host, "port=" + port, name].concat(scheme ? ["url=" + scheme + "://" + host] : []), { tags: tags, test: "MASTG-TEST-0238",
        items: plain ? [] : ["NETWORK-03"], backtrace: scheme ? xr.bt(undefined, BT) : [] });
    });

    const WebView = xr.javaUse("android.webkit.WebView");
    javaHook(WebView, "loadUrl", function (args) { urlEvent("android.webkit.WebView.loadUrl", args[0]); });

    const HttpURLConnection = xr.javaUse("java.net.HttpURLConnection");
    const URLConnection = xr.javaUse("java.net.URLConnection");
    ["setRequestProperty", "addRequestProperty"].forEach(function (m) {
      javaHook(URLConnection || HttpURLConnection, m, function (args) { authHeader("java.net.URLConnection." + m, args[0], args[1]); });
    });

    const System = xr.javaUse("java.lang.System");
    javaHook(System, "setProperty", function (args) {
      const key = String(args[0]);
      if (!/^(http|https|socks)\.proxy(Host|Port)$/.test(key)) return;
      xr.evidence("java.lang.System.setProperty", [key, xr.str(args[1])], { tags: ["proxy-set"], items: ["NETWORK-03"] });
    });
    const HttpResponseCache = xr.javaUse("android.net.http.HttpResponseCache");
    if (HttpResponseCache) {
      javaHook(HttpResponseCache, "install", function (args) {
        xr.evidence("android.net.http.HttpResponseCache.install", [xr.str(args[0]), "maxSize=" + xr.str(args[1])], { tags: [], items: ["NETWORK-03"] });
      });
    }
    nativeStack = detectNativeStack();
    if (nativeStack !== null || NATIVE_CONNECT) {
      const listener = xr.cHook("libc.so", "connect", function (a) { nativeConnect(a); });
      if (listener) hooked++; else failed++;
    }
    xr.require(["java.net.URL.$init", "java.net.URL.openConnection", "javax.net.ssl.SSLContext.getInstance", "java.net.Socket.connect", "android.webkit.WebView.loadUrl"]);
    if (nativeStack !== null) {
      xr.log("warn", "비JVM 네트워크 스택 감지 (" + nativeStack + ") → java.net/OkHttp 관측 밖 전송, 평문 여부는 flow.cleartext(프록시)로 확정");
      xr.progress("hooked", { hooked: hooked, failed: failed, partial: true,
        detail: "비JVM 네트워크 스택 감지(" + nativeStack + ") → java.net/OkHttp 미관측 전송은 flow.cleartext(프록시)로 확정" });
    } else {
      xr.progress("hooked", { hooked: hooked, failed: failed });
    }
    // spawn 직후에는 아직 없던 네이티브 스택이 나중에 올라오면 그때 부분 관측으로 고쳐 알린다
    const known = String(nativeStack || "").split(",");
    xr.watchLibs(null, function (m) { return known.indexOf(m.name) < 0 && (NATIVE_STACK_RX.test(m.name) || BUNDLED_TLS_RX.test(m.name)) ? m.name : null; });
  });
})();
