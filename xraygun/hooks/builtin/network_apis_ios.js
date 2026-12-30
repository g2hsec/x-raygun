// @xraygun name: network_apis_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: NETWORK-03, AUTH-02
// @xraygun tests: MASTG-TEST-0343, MASTG-TEST-0344, MASTG-TEST-0345, MASTG-TEST-0323, MASTG-TEST-0321
// @xraygun autorun: true
// @xraygun priority: 40
// @xraygun bridges: objc
// @xraygun params: {"rate": 15, "connect_events": true, "backtrace_frames": 6}
// @xraygun description: NSURLSession 작업·NSURLConnection·WKWebView 요청 URL, URLSession·Network.framework·SecureTransport TLS 최소 버전, CFStream SSL 설정, 소켓 connect 목적지 관측 (마스킹 사용 시 인증 헤더는 이름만)
// @xraygun version: 1
//
// TLS and cleartext configuration evidence for NETWORK-03 on iOS (MASTG-TEST-0343 URLSession TLS configuration, MASTG-TEST-0344
// Network.framework TLS configuration, MASTG-TEST-0345 TLS configured outside both (SecureTransport), MASTG-TEST-0323 low-level
// networking, MASTG-TEST-0321 HTTP URLs); the verdict belongs to flow.*.
// URLs and the headers that carry credentials (Authorization, Cookie, API key headers) are reported with their values; unless mask_mode
// is off, URLs keep scheme, host and path (masked) with the query parameter names and the headers are reduced to their names; a request
// that carries such a header (auth-header) is also hinted to AUTH-02, the evidence-only row of the token transport (network_apis_android
// hints its header calls the same way). Socket destinations are joined to host names learnt from getaddrinfo results. Third-party TLS
// stacks (OpenSSL in Flutter or games) are outside this script. Nothing is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 15);
  const CONNECT = P.connect_events !== false;
  const BT = Number(P.backtrace_frames || 6);
  const TLS_VERSION = { 0x0300: "SSLv3", 0x0301: "TLSv1.0", 0x0302: "TLSv1.1", 0x0303: "TLSv1.2", 0x0304: "TLSv1.3", 0xfeff: "DTLSv1.0", 0xfefd: "DTLSv1.2" };
  const SSL_PROTOCOL = { 0: "unknown", 1: "SSLv2", 2: "SSLv3", 3: "SSLv3only", 4: "TLSv1.0", 5: "TLSv1only", 6: "all", 7: "TLSv1.1", 8: "TLSv1.2", 9: "DTLSv1.0",
    10: "TLSv1.3", 11: "DTLSv1.2", 999: "max" };
  const AUTH_HEADER_RX = /^(authorization|proxy-authorization|cookie|x-api-key|x-auth-token|x-access-token|api-key|apikey)$/i;
  const LOOPBACK_RX = /^(localhost|127\.|::1$|0\.0\.0\.0)/;
  const WEAK_TAGS = ["cleartext", "plain-tcp-80", "weak-tls", "validation-off"];
  const TLS_ITEMS = ["NETWORK-03"];
  const AUTH_ITEMS = ["NETWORK-03", "AUTH-02"];   // Authorization 계열 헤더를 실은 요청: AUTH-02 증적 전용 행에도 전달
  const JS_TID = Process.getCurrentThreadId();
  const depth = {};        // tid → resume 중첩 (상위 클래스 resume 중복 제거)
  const hostOfIp = {};     // ip → host (getaddrinfo 결과)
  const seenConnect = {};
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
    try { xr.attach(target, listener(name, callbacks)); hooked++; return true; } catch (e) { failed++; xr.log("warn", name + " 후킹 실패: " + e); return false; }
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
      xr.attach(imp, listener(cls + " " + sel, callbacks));
      attachedImps[key] = true;
      hooked++;
      return true;
    } catch (e) { failed++; xr.log("warn", cls + " " + sel + " 후킹 실패: " + e); return false; }
  }
  function raw(p, n) {
    if (!p || p.isNull()) return null;
    try { const s = new ObjC.Object(p).toString(); return s.length > (n || 1024) ? s.slice(0, n || 1024) : s; } catch (e) { return null; }
  }
  function emit(api, args, tags, ctx, test, items) {
    // 평문·취약 설정은 상한을 따로 쓴다: 같은 상한을 나눠 쓰면 https 요청 폭주에 묻힌다
    const weak = tags.some(function (t) { return WEAK_TAGS.indexOf(t) >= 0; });
    if (!xr.ratelimit(weak ? "networkWeak" : "network", RATE)) return;
    const body = { tags: tags, items: items || TLS_ITEMS, backtrace: xr.bt(ctx, BT) };
    if (test) body.test = test;
    xr.evidence(api, args, body);
  }

  // ---------------------------------------------------------------- URL·요청 요약 (마스킹 사용 시 질의 값·헤더 값은 제외)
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
  function schemeHost(url) {
    const m = /^([a-z][a-z0-9+.-]*):[/][/]([^/?#:]*)/i.exec(String(url || ""));
    return m ? { scheme: m[1].toLowerCase(), host: m[2].toLowerCase() } : { scheme: "", host: "" };
  }
  function requestInfo(reqPtr) {
    // NSURLRequest → { url, method, auth(헤더 이름), shown(표시: mask off 는 이름=값) }
    const info = { url: null, method: "GET", auth: [], shown: [] };
    if (!reqPtr || reqPtr.isNull()) return info;
    const req = new ObjC.Object(reqPtr);
    const u = req.URL();
    if (u !== null) info.url = u.absoluteString().toString();
    try { const m = req.HTTPMethod(); if (m !== null) info.method = m.toString(); } catch (e) { info.method = "?"; }
    try {
      const headers = req.allHTTPHeaderFields();
      if (headers !== null) {
        const keys = headers.allKeys();
        const n = Math.min(Number(keys.count()), 64);
        for (let i = 0; i < n; i++) {
          const k = keys.objectAtIndex_(i).toString();
          if (!AUTH_HEADER_RX.test(k)) continue;
          info.auth.push(k);
          info.shown.push(xr.mask === "off" ? k + "=" + xr.trunc(String(headers.objectForKey_(keys.objectAtIndex_(i))), 160) : k);
        }
      }
    } catch (e) { /* 헤더 없음 */ }
    return info;
  }
  function urlEvent(api, info, ctx) {
    if (!info.url) return;
    const sh = schemeHost(info.url);
    if (!xr.ratelimit("url:" + info.method + sh.host + info.url.split("?")[0], 1)) return;
    const tags = ["url"];
    if ((sh.scheme === "http" || sh.scheme === "ws") && !LOOPBACK_RX.test(sh.host)) tags.push("cleartext");
    if (info.auth.length > 0) tags.push("auth-header");
    const shown = [info.method, maskUrl(info.url)].concat(info.auth.length > 0 ? xr.argList("authHeaders=", info.shown) : []);
    emit(api, shown, tags, ctx, tags.indexOf("cleartext") >= 0 ? "MASTG-TEST-0321" : null, info.auth.length > 0 ? AUTH_ITEMS : TLS_ITEMS);
  }

  // ---------------------------------------------------------------- NSURLSession 작업 resume (클래스 클러스터 구현마다 후킹)
  ["NSURLSessionTask", "__NSCFURLSessionTask", "__NSCFLocalSessionTask", "__NSCFLocalDataTask", "__NSCFLocalUploadTask", "__NSCFLocalDownloadTask",
   "__NSCFURLSessionWebSocketTask", "NSURLSessionWebSocketTask", "__NSCFBackgroundSessionTask", "__NSCFBackgroundDataTask", "__NSCFBackgroundDownloadTask",
   "__NSCFBackgroundUploadTask"].forEach(function (cls) {
    objcAttach(cls, "- resume", {
      onEnter: function (args) {
        depth[this.threadId] = (depth[this.threadId] || 0) + 1;
        if (depth[this.threadId] !== 1) return;
        const task = new ObjC.Object(args[0]);
        let req = task.currentRequest();
        if (req === null) req = task.originalRequest();
        if (req !== null) urlEvent("-[NSURLSessionTask resume]", requestInfo(req.handle), this.context);
      },
      onLeave: function () { const d = (depth[this.threadId] || 1) - 1; if (d <= 0) delete depth[this.threadId]; else depth[this.threadId] = d; }
    });
  });
  // NSURLConnection (레거시)
  objcAttach("NSURLConnection", "- initWithRequest:delegate:startImmediately:", { onEnter: function (args) { urlEvent("-[NSURLConnection initWithRequest:delegate:startImmediately:]", requestInfo(args[2]), this.context); } });
  objcAttach("NSURLConnection", "+ sendSynchronousRequest:returningResponse:error:", { onEnter: function (args) { urlEvent("+[NSURLConnection sendSynchronousRequest:returningResponse:error:]", requestInfo(args[2]), this.context); } });
  objcAttach("NSURLConnection", "+ sendAsynchronousRequest:queue:completionHandler:", { onEnter: function (args) { urlEvent("+[NSURLConnection sendAsynchronousRequest:queue:completionHandler:]", requestInfo(args[2]), this.context); } });
  // WKWebView 요청 (WebKit 네트워크 프로세스로 넘어가므로 앱 쪽 진입점에서 본다)
  objcAttach("WKWebView", "- loadRequest:", { onEnter: function (args) { urlEvent("-[WKWebView loadRequest:]", requestInfo(args[2]), this.context); } });

  // ---------------------------------------------------------------- TLS 버전 설정 (URLSession·Network.framework·SecureTransport)
  function tlsEvent(api, label, weak, ctx, test) {
    const tags = weak ? ["weak-tls"] : [];
    emit(api, [label], tags, ctx, test);
  }
  ["NSURLSessionConfiguration", "__NSCFURLSessionConfiguration"].forEach(function (cls) {
    objcAttach(cls, "- setTLSMinimumSupportedProtocolVersion:", {
      onEnter: function (args) { const v = args[2].toUInt32() & 0xffff; tlsEvent("-[NSURLSessionConfiguration setTLSMinimumSupportedProtocolVersion:]", "min=" + (TLS_VERSION[v] || ("0x" + v.toString(16))), v < 0x0303 || v === 0xfeff, this.context, "MASTG-TEST-0343"); }
    });
    objcAttach(cls, "- setTLSMaximumSupportedProtocolVersion:", {
      onEnter: function (args) { const v = args[2].toUInt32() & 0xffff; tlsEvent("-[NSURLSessionConfiguration setTLSMaximumSupportedProtocolVersion:]", "max=" + (TLS_VERSION[v] || ("0x" + v.toString(16))), v < 0x0303 || v === 0xfeff, this.context, "MASTG-TEST-0343"); }
    });
    objcAttach(cls, "- setTLSMinimumSupportedProtocol:", {
      onEnter: function (args) { const v = args[2].toInt32(); tlsEvent("-[NSURLSessionConfiguration setTLSMinimumSupportedProtocol:]", "min=" + (SSL_PROTOCOL[v] || v), v > 0 && v < 8 && v !== 6, this.context, "MASTG-TEST-0343"); }
    });
    objcAttach(cls, "- setTLSMaximumSupportedProtocol:", {
      onEnter: function (args) { const v = args[2].toInt32(); tlsEvent("-[NSURLSessionConfiguration setTLSMaximumSupportedProtocol:]", "max=" + (SSL_PROTOCOL[v] || v), v > 0 && v < 8 && v !== 6, this.context, "MASTG-TEST-0343"); }
    });
  });
  ["sec_protocol_options_set_min_tls_protocol_version", "sec_protocol_options_set_max_tls_protocol_version"].forEach(function (name) {
    cAttach(null, name, {
      onEnter: function (args) { const v = args[1].toUInt32() & 0xffff; tlsEvent(name, (TLS_VERSION[v] || ("0x" + v.toString(16))), v < 0x0303 || v === 0xfeff, this.context, "MASTG-TEST-0344"); }
    });
  });
  cAttach(null, "sec_protocol_options_set_tls_min_version", {
    onEnter: function (args) { const v = args[1].toInt32(); tlsEvent("sec_protocol_options_set_tls_min_version", "min=" + (SSL_PROTOCOL[v] || v), v > 0 && v < 8 && v !== 6, this.context, "MASTG-TEST-0344"); }
  });
  cAttach(null, "sec_protocol_options_set_verify_block", {
    onEnter: function () { emit("sec_protocol_options_set_verify_block", ["custom verify block"], [], this.context, "MASTG-TEST-0344"); }
  });
  cAttach("Security", "SSLSetProtocolVersionMin", {
    onEnter: function (args) { const v = args[1].toInt32(); tlsEvent("SSLSetProtocolVersionMin", "min=" + (SSL_PROTOCOL[v] || v), v > 0 && v < 8 && v !== 6, this.context, "MASTG-TEST-0345"); }
  });
  [["SSLSetEnableCertVerify", false], ["SSLSetAllowsAnyRoot", true], ["SSLSetAllowsExpiredCerts", true], ["SSLSetAllowsExpiredRoots", true]].forEach(function (pair) {
    cAttach("Security", pair[0], {
      onEnter: function (args) {
        const on = (args[1].toInt32() & 0xff) !== 0;
        const off = pair[1] ? on : !on;
        const tags = off ? ["validation-off"] : [];
        emit(pair[0], ["value=" + on], tags, this.context, "MASTG-TEST-0345");
      }
    });
  });

  // ---------------------------------------------------------------- CFStream SSL 설정·소켓 스트림
  function streamProperty(api) {
    return {
      onEnter: function (args) {
        const key = raw(args[1], 80);
        if (key === "kCFStreamPropertySSLSettings") {
          if (args[2].isNull()) return;
          const d = new ObjC.Object(args[2]);
          const tags = [];
          const shown = [];
          const validates = d.objectForKey_("kCFStreamSSLValidatesCertificateChain");
          if (validates !== null) { const v = !!validates.boolValue(); shown.push("validatesChain=" + v); if (!v) tags.push("validation-off"); }
          const level = d.objectForKey_("kCFStreamSSLLevel");
          if (level !== null) { const lv = level.toString(); shown.push("level=" + lv); if (/SSLv2|SSLv3|TLSv1$/.test(lv)) tags.push("weak-tls"); }
          const peer = d.objectForKey_("kCFStreamSSLPeerName");
          // kCFStreamSSLPeerName 이 kCFNull(NSNull) 이면 호스트 이름 검증을 하지 않는다
          if (peer !== null && (peer.$className === "NSNull" || peer.toString().length === 0)) { shown.push("peerName=null"); tags.push("validation-off"); }
          emit(api, ["kCFStreamPropertySSLSettings"].concat(shown), tags, this.context, "MASTG-TEST-0323");
        } else if (key === "kCFStreamPropertySocketSecurityLevel") {
          const lv = raw(args[2], 80) || "?";
          const tags = /None$/.test(lv) ? ["cleartext"] : (/SSLv2|SSLv3|TLSv1$/.test(lv) ? ["weak-tls"] : []);
          emit(api, ["kCFStreamPropertySocketSecurityLevel", "level=" + lv], tags, this.context, "MASTG-TEST-0323");
        }
      }
    };
  }
  cAttach("CoreFoundation", "CFReadStreamSetProperty", streamProperty("CFReadStreamSetProperty"));
  cAttach("CoreFoundation", "CFWriteStreamSetProperty", streamProperty("CFWriteStreamSetProperty"));
  function socketStream(api, hostIdx, portIdx) {
    return {
      onEnter: function (args) {
        const host = raw(args[hostIdx], 120) || "?";
        const port = args[portIdx].toUInt32() & 0xffff;
        const tags = port === 80 ? ["connect", "plain-tcp-80"] : ["connect"];
        const target = xr.maskLike(host) + ":" + port;
        emit(api, [target], tags, this.context, "MASTG-TEST-0323");
      }
    };
  }
  cAttach("CoreFoundation", "CFStreamCreatePairWithSocketToHost", socketStream("CFStreamCreatePairWithSocketToHost", 1, 2));
  objcAttach("NSStream", "+ getStreamsToHostWithName:port:inputStream:outputStream:", socketStream("+[NSStream getStreamsToHostWithName:port:inputStream:outputStream:]", 2, 3));

  // ---------------------------------------------------------------- Network.framework 연결 대상
  const epHost = exportOf(null, "nw_endpoint_get_hostname");
  const epPort = exportOf(null, "nw_endpoint_get_port");
  const getHostname = epHost ? new NativeFunction(epHost, "pointer", ["pointer"]) : null;
  const getPort = epPort ? new NativeFunction(epPort, "uint16", ["pointer"]) : null;
  cAttach(null, "nw_connection_create", {
    onEnter: function (args) {
      if (getHostname === null || getPort === null || args[0].isNull()) return;
      const hp = getHostname(args[0]);
      const host = hp.isNull() ? "?" : (hp.readUtf8String() || "?");
      const port = getPort(args[0]);
      const tags = port === 80 ? ["connect", "plain-tcp-80"] : ["connect"];
      if (!xr.ratelimit("nw:" + host + ":" + port, 1)) return;
      const target = xr.maskLike(host) + ":" + port;
      emit("nw_connection_create", [target], tags, this.context, "MASTG-TEST-0344");
    }
  });

  // ---------------------------------------------------------------- getaddrinfo 결과 → connect 목적지 이름
  function ipOf(sa) {
    const family = sa.add(1).readU8();
    if (family === 2) {
      const b = new Uint8Array(sa.add(4).readByteArray(4));
      return { ip: b[0] + "." + b[1] + "." + b[2] + "." + b[3], port: (sa.add(2).readU8() << 8) | sa.add(3).readU8() };
    }
    if (family === 30) {
      const b = new Uint8Array(sa.add(8).readByteArray(16));
      const parts = [];
      for (let i = 0; i < 16; i += 2) parts.push(((b[i] << 8) | b[i + 1]).toString(16));
      return { ip: parts.join(":"), port: (sa.add(2).readU8() << 8) | sa.add(3).readU8() };
    }
    return null;
  }
  if (CONNECT) {
    cAttach("libsystem_info.dylib", "getaddrinfo", {
      onEnter: function (args) { this.node = args[0].isNull() ? null : args[0].readCString(); this.res = args[3]; },
      onLeave: function (retval) {
        if (retval.toInt32() !== 0 || !this.node) return;
        let ai = this.res.readPointer();
        for (let i = 0; i < 16 && !ai.isNull(); i++) {
          const sa = ai.add(32).readPointer();
          if (!sa.isNull()) { const a = ipOf(sa); if (a && Object.keys(hostOfIp).length < 512) hostOfIp[a.ip] = this.node; }
          ai = ai.add(40).readPointer();
        }
      }
    });
    cAttach("libsystem_kernel.dylib", "connect", {
      onEnter: function (args) {
        if (args[1].isNull()) return;
        const a = ipOf(args[1]);
        if (a === null || a.port === 53 || a.port === 5353 || LOOPBACK_RX.test(a.ip)) return;
        const key = a.ip + ":" + a.port;
        if (seenConnect[key] || Object.keys(seenConnect).length > 1024) return;
        seenConnect[key] = true;
        const host = hostOfIp[a.ip] || "-";
        const tags = a.port === 80 ? ["connect", "plain-tcp-80"] : ["connect"];
        emit("connect", [xr.maskLike(host) + " " + key], tags, this.context, "MASTG-TEST-0323");
      }
    });
  }

  if (hooked === 0) xr.progress("unsupported", { detail: "네트워크 API 후킹 대상 미발견" });
  else xr.progress("hooked", { hooked: hooked, failed: failed });
})();
