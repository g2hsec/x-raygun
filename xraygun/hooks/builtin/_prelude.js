// xraygun 후킹 스크립트 프리루드 (xraygun.hook/1 메시지 규약, DESIGN §4.7). 호스트가 고전 스크립트 앞에 자동으로 붙인다.
// 전제: 바로 앞 줄에 `const __XRAYGUN__ = {...};` 상수가 있다 (params, script, session, stage, platform, package, apiLevel, osVersion,
// frida, maxEvents). 이 파일은 Java/ObjC/Swift 전역을 읽지 않는다 (지연 브리지 접근자가 로드를 유발하므로 상태 확인은
// Object.getOwnPropertyDescriptor 로만 한다). 스크립트는 send() 만 쓰고 recv().wait() 는 브리지 로더 전용이다.
const xr = {
  params: (__XRAYGUN__ && __XRAYGUN__.params) || {},
  script: __XRAYGUN__.script,
  session: __XRAYGUN__.session,
  stage: __XRAYGUN__.stage || "late",
  platform: __XRAYGUN__.platform,
  package: __XRAYGUN__.package,
  apiLevel: __XRAYGUN__.apiLevel,
  osVersion: __XRAYGUN__.osVersion,
  maxEvents: __XRAYGUN__.maxEvents || 5000,
  seq: 0,
  _dropped: 0,
  _buckets: {},
  _once: {},
  _maskRules: [
    { rx: /(Bearer\s+)([A-Za-z0-9\-_.=]{16,})/g, keep: 1 },
    { rx: /eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}(?:\.[A-Za-z0-9\-_]*)?/g, keep: 0 },
    { rx: /\b(?:\d{4}[- ]?){3}\d{4}\b/g, keep: 0 },
    { rx: /\b\d{6}-[1-4]\d{6}\b/g, keep: 0 },
    { rx: /\b01[016789]-?\d{3,4}-?\d{4}\b/g, keep: 0 },
    { rx: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, keep: 0 }
  ],

  // ---------------------------------------------------------------- 송신
  send(kind, body, data) {
    body = body || {};
    body.schema = "xraygun.hook/1";
    body.kind = kind;
    body.script = xr.script;
    body.seq = ++xr.seq;
    body.ts = Date.now();
    try { body.tid = Process.getCurrentThreadId(); } catch (e) { body.tid = 0; }
    if (xr._dropped > 0) { body.dropped = xr._dropped; xr._dropped = 0; }
    if (data !== undefined && data !== null) { send(body, data); } else { send(body); }
  },
  evidence(api, args, extra) {
    xr.send("evidence", Object.assign({ api: xr.trunc(String(api), 160), args: (args || []).map(xr.str) }, extra || {}));
  },
  finding(status, summary, extra) {
    xr.send("finding", Object.assign({ status: status, summary: xr.trunc(String(summary), 300) }, extra || {}));
  },
  verdict(item, status, summary, extra) {
    xr.send("verdict", Object.assign({ item: item, status: status, summary: xr.trunc(String(summary), 300) }, extra || {}));
  },
  log(level, msg) {
    xr.send("log", { level: level, msg: xr.str(msg) });
  },
  file(name, mime, buf, extra) {
    const size = buf && buf.byteLength !== undefined ? buf.byteLength : (buf ? buf.length : 0);
    xr.send("file", Object.assign({ name: name, mime: mime, size: size }, extra || {}), buf);
  },
  progress(phase, extra) {
    xr.send("progress", Object.assign({ phase: phase }, extra || {}));
  },

  // ---------------------------------------------------------------- 문자열·마스킹
  str(v) {
    let s;
    if (v === null || v === undefined) { return "null"; }
    if (typeof v === "string") { s = v; }
    else if (typeof v === "number" || typeof v === "boolean" || typeof v === "bigint") { s = String(v); }
    else if (v instanceof ArrayBuffer) { s = "<bytes:" + v.byteLength + ">"; }
    else {
      try {
        s = (typeof v.toString === "function" && v.toString !== Object.prototype.toString) ? v.toString() : JSON.stringify(v);
      } catch (e) {
        try { s = JSON.stringify(v); } catch (e2) { s = "<unprintable>"; }
      }
      if (s === undefined || s === null) { s = "null"; }
    }
    s = xr.trunc(String(s), 256);
    return xr.maskLike(s);
  },
  maskLike(s) {
    if (typeof s !== "string" || s.length === 0) { return s; }
    let out = s;
    for (const rule of xr._maskRules) {
      out = out.replace(rule.rx, function () {
        const m = arguments;
        if (rule.keep === 1) { return m[1] + "<masked:" + m[2].length + ">"; }
        return "<masked:" + m[0].length + ">";
      });
    }
    return out;
  },
  trunc(s, n) {
    s = (s === null || s === undefined) ? "null" : String(s);
    n = n || 256;
    return s.length > n ? s.slice(0, n) + "…" : s;
  },
  hash(bytesOrString) {
    try { return Checksum.compute("sha256", bytesOrString); } catch (e) { return null; }
  },
  objcStr(p) {
    // 객체 포인터로 확실한 인자만 전달한다 (원시값 포인터를 객체로 읽으면 대상 프로세스가 비정상 종료할 수 있다)
    if (p === null || p === undefined) { return "null"; }
    if (xr.bridgeState("ObjC") !== "loaded") { return xr.str(p); }
    try {
      if (!ObjC.available || p.isNull()) { return xr.str(p); }
      return xr.str(new ObjC.Object(p).toString());
    } catch (e) { return xr.str(p); }
  },

  // ---------------------------------------------------------------- 브리지 상태·백트레이스
  bridgeState(name) {
    const d = Object.getOwnPropertyDescriptor(globalThis, name);
    return !d ? "absent" : (d.get ? "served" : "loaded");
  },
  bt(ctx, n) {
    n = n || 12;
    try {
      if (xr.bridgeState("Java") === "loaded" && Java.available) {
        const Log = Java.use("android.util.Log");
        const Exception = Java.use("java.lang.Exception");
        const lines = Log.getStackTraceString(Exception.$new()).split("\n").map(function (l) { return l.trim(); })
          .filter(function (l) { return l.length > 0 && l.indexOf("java.lang.Exception") !== 0; });
        return lines.slice(0, n).map(function (l) { return xr.trunc(l, 200); });
      }
    } catch (e) { /* 네이티브 경로로 대체 */ }
    try {
      return Thread.backtrace(ctx, Backtracer.ACCURATE).slice(0, n).map(function (a) { return xr.trunc(DebugSymbol.fromAddress(a).toString(), 200); });
    } catch (e) { return []; }
  },

  // ---------------------------------------------------------------- 빈도 제한·1회 실행
  ratelimit(key, perSec) {
    perSec = perSec || 20;
    const now = Date.now();
    let b = xr._buckets[key];
    if (!b) { b = xr._buckets[key] = { tokens: perSec, last: now }; }
    const refill = ((now - b.last) / 1000) * perSec;
    if (refill > 0) { b.tokens = Math.min(perSec, b.tokens + refill); b.last = now; }
    if (b.tokens < 1) { xr._dropped += 1; return false; }
    b.tokens -= 1;
    return true;
  },
  once(key) {
    if (xr._once[key]) { return false; }
    xr._once[key] = true;
    return true;
  },

  // ---------------------------------------------------------------- 훅 헬퍼 (Frida 17 API)
  javaUse(name) {
    try { return Java.use(name); } catch (e) { return null; }
  },
  hookAll(cls, method, fn) {
    // 모든 오버로드에 대해 원본 호출 뒤 fn(args, retval, this) 를 부른다. 반환값은 바꾸지 않는다 (관측 전용).
    let hooked = 0;
    if (!cls || !cls[method]) { return 0; }
    const overloads = cls[method].overloads || [];
    for (const ov of overloads) {
      try {
        ov.implementation = function () {
          const args = Array.prototype.slice.call(arguments);
          const ret = ov.apply(this, arguments);
          try { fn(args, ret, this); } catch (e) { xr.log("warn", "hook callback error: " + e); }
          return ret;
        };
        hooked += 1;
      } catch (e) { xr.log("warn", method + " overload hook failed: " + e); }
    }
    return hooked;
  },
  objcHook(cls, sel, fn) {
    // ObjC.available && 클래스·셀렉터 존재 시에만 Interceptor 로 구현을 관측한다 (args 는 네이티브 포인터, args[0]=self, args[1]=_cmd)
    try {
      if (!ObjC.available) { return null; }
      const klass = ObjC.classes[cls];
      if (!klass || !klass[sel]) { return null; }
      const impl = klass[sel].implementation;
      return Interceptor.attach(impl, {
        onEnter(a) { this._xrArgs = [a[0], a[1], a[2], a[3], a[4], a[5]]; },
        onLeave(ret) { try { fn(this._xrArgs, ret, this); } catch (e) { xr.log("warn", sel + " callback error: " + e); } }
      });
    } catch (e) { xr.log("warn", cls + " " + sel + " hook failed: " + e); return null; }
  },
  cHook(mod, sym, fn) {
    let target = null;
    try {
      if (mod) {
        const m = Process.findModuleByName(mod);
        target = m ? m.findExportByName(sym) : null;
      }
      if (!target) {
        // 모듈 이름이 다르거나 심볼이 다른 이미지에 있을 때(예: CommonCrypto 심볼은 libcommonCrypto.dylib) 전역 탐색으로 대체
        target = Module.findGlobalExportByName(sym);
      }
    } catch (e) { target = null; }
    if (!target) { xr.log("debug", "export not found: " + (mod || "*") + "!" + sym); return null; }
    return Interceptor.attach(target, {
      onEnter(a) { this._xrArgs = [a[0], a[1], a[2], a[3], a[4], a[5]]; },
      onLeave(ret) { try { fn(this._xrArgs, ret, this); } catch (e) { xr.log("warn", sym + " callback error: " + e); } }
    });
  },

  // ---------------------------------------------------------------- 시작 인사
  hello() {
    xr.send("hello", {
      fridaVersion: Frida.version, runtime: Script.runtime, pid: Process.id, arch: Process.arch, platform: Process.platform,
      deviceNow: Date.now(),
      bridges: { Java: xr.bridgeState("Java"), ObjC: xr.bridgeState("ObjC"), Swift: xr.bridgeState("Swift") }
    });
  }
};
globalThis.xr = xr;
recv("xraygun:init", function (m) {
  xr.params = Object.assign(xr.params, (m && m.params) || {});
  xr.stage = (m && m.stage) || xr.stage;
});
xr.hello();
